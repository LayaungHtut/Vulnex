"""Recurring scan schedules API (`/api/v1/scan-schedules`) with 5-field cron validation."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from vulnex import audit
from vulnex.authz import Permission, Principal
from vulnex.db import tenant_tx
from vulnex.deps import client_ip, engine_of, require
from vulnex.scope import entries_by_group, group_row, is_authorized
from vulnex_worker_protocol.targets import Kind, Target, scope_problem

router = APIRouter(prefix="/api/v1/scan-schedules", tags=["scan-schedules"])

Reader = Annotated[Principal, Depends(require(Permission.SCHEDULES_READ))]
Manager = Annotated[Principal, Depends(require(Permission.SCHEDULES_MANAGE))]

ScheduleEngine = Literal["builtin", "openvas", "wazuh", "openscap", "nuclei"]


def _parse_cron_field(field: str, min_val: int, max_val: int) -> set[int]:
    values: set[int] = set()
    for part in field.split(","):
        step = 1
        if "/" in part:
            part, step_str = part.split("/", 1)
            if not step_str.isdigit() or int(step_str) < 1:
                raise ValueError(f"Invalid cron step: {field!r}")
            step = int(step_str)
        if part == "*":
            start, end = min_val, max_val
        elif "-" in part:
            s_str, e_str = part.split("-", 1)
            if not (s_str.isdigit() and e_str.isdigit()):
                raise ValueError(f"Invalid cron range: {field!r}")
            start, end = int(s_str), int(e_str)
        elif part.isdigit():
            start = end = int(part)
        else:
            raise ValueError(f"Invalid cron token: {field!r}")
        if start < min_val or end > max_val or start > end:
            raise ValueError(f"Cron value out of bounds ({min_val}-{max_val}): {field!r}")
        values.update(range(start, end + 1, step))
    return values


def compute_next_run(cron_expression: str, *, after: datetime | None = None) -> datetime:
    """Validate a standard 5-field cron expression and compute the next UTC run time."""
    parts = cron_expression.strip().split()
    if len(parts) != 5:
        raise ValueError("Cron expression must have exactly 5 fields: minute hour dom month dow")
    minutes = _parse_cron_field(parts[0], 0, 59)
    hours = _parse_cron_field(parts[1], 0, 23)
    doms = _parse_cron_field(parts[2], 1, 31)
    months = _parse_cron_field(parts[3], 1, 12)
    dows = _parse_cron_field(parts[4], 0, 7)
    if 7 in dows:
        dows.add(0)

    cursor = (after or datetime.now(UTC)).astimezone(UTC).replace(
        second=0, microsecond=0
    ) + timedelta(minutes=1)
    # Search up to 366 days ahead.
    limit = cursor + timedelta(days=366)
    while cursor <= limit:
        if cursor.month not in months:
            next_month = cursor.month + 1
            next_year = cursor.year + (1 if next_month > 12 else 0)
            cursor = cursor.replace(
                year=next_year, month=((next_month - 1) % 12) + 1, day=1, hour=0, minute=0
            )
            continue
        # Python weekday(): Mon=0..Sun=6; cron dow: Sun=0, Mon=1..Sat=6
        cron_dow = (cursor.weekday() + 1) % 7
        if cursor.day not in doms or cron_dow not in dows:
            cursor = (cursor + timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cursor.hour not in hours:
            cursor = (cursor + timedelta(hours=1)).replace(minute=0)
            continue
        if cursor.minute not in minutes:
            cursor += timedelta(minutes=1)
            continue
        return cursor
    raise ValueError("No valid future run time found for cron expression within 1 year")


class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    engine: ScheduleEngine = "builtin"
    integration_id: uuid.UUID | None = None
    profile_id: uuid.UUID | None = None
    cron_expression: str = Field(min_length=9, max_length=100, examples=["0 2 * * 1"])
    timezone: str = Field(default="UTC", max_length=64)
    enabled: bool = True


class SchedulePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    cron_expression: str | None = Field(default=None, min_length=9, max_length=100)
    enabled: bool | None = None


class ScheduleOut(BaseModel):
    id: uuid.UUID
    name: str
    scope_group_id: uuid.UUID
    scope_group_name: str
    asset_ids: list[uuid.UUID]
    engine: ScheduleEngine
    integration_id: uuid.UUID | None
    profile_id: uuid.UUID | None
    cron_expression: str
    timezone: str
    enabled: bool
    next_run_at: datetime | None
    last_run_at: datetime | None
    last_scan_id: uuid.UUID | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


@router.get("")
def list_schedules(request: Request, principal: Reader) -> list[ScheduleOut]:
    with tenant_tx(engine_of(request), principal) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT s.*, g.name AS scope_group_name FROM app.scan_schedule s "
                    "JOIN app.scope_group g "
                    "  ON g.tenant_id = s.tenant_id AND g.id = s.scope_group_id "
                    "WHERE s.tenant_id = app.current_tenant() ORDER BY s.created_at DESC"
                )
            )
            .mappings()
            .all()
        )
    return [ScheduleOut(**r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_schedule(
    body: ScheduleIn,
    request: Request,
    principal: Manager,
) -> ScheduleOut:
    try:
        next_run = compute_next_run(body.cron_expression)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None

    asset_ids = sorted(set(body.asset_ids))
    with tenant_tx(engine_of(request), principal) as conn:
        assets = (
            conn.execute(
                text(
                    "SELECT id, scope_group_id, kind, target, status FROM app.asset "
                    "WHERE tenant_id = app.current_tenant() AND id = ANY(:ids)"
                ),
                {"ids": asset_ids},
            )
            .mappings()
            .all()
        )
        if len(assets) != len(asset_ids):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")
        if any(a["status"] != "active" for a in assets):
            raise HTTPException(status.HTTP_409_CONFLICT, "Retired assets cannot be scheduled")
        groups = {a["scope_group_id"] for a in assets}
        if len(groups) != 1:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "All scheduled assets must belong to the same scope group",
            )
        group_id = groups.pop()
        group = group_row(conn, group_id, lock=True)
        entries = entries_by_group(conn).get(group_id, [])
        if not is_authorized(group["attested_digest"], entries):  # type: ignore[arg-type]
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "Scope group must be authorized before scheduling scans",
            )
        for a in assets:
            prob = scope_problem(Target(Kind(a["kind"]), str(a["target"])), entries)
            if prob:
                raise HTTPException(status.HTTP_409_CONFLICT, f"{a['target']}: {prob}")

        try:
            row = (
                conn.execute(
                    text(
                        "INSERT INTO app.scan_schedule ("
                        "  tenant_id, name, scope_group_id, asset_ids, engine, integration_id,"
                        "  profile_id, cron_expression, timezone, enabled, next_run_at, created_by"
                        ") VALUES ("
                        "  app.current_tenant(), :name, :gid, :aids, :engine, :iid, :pid,"
                        "  :cron, :tz, :enabled, :next_run, :by"
                        ") RETURNING *"
                    ),
                    {
                        "name": body.name.strip(),
                        "gid": group_id,
                        "aids": asset_ids,
                        "engine": body.engine,
                        "iid": body.integration_id,
                        "pid": body.profile_id,
                        "cron": body.cron_expression.strip(),
                        "tz": body.timezone.strip() or "UTC",
                        "enabled": body.enabled,
                        "next_run": next_run if body.enabled else None,
                        "by": principal.user_id,
                    },
                )
                .mappings()
                .one()
            )
        except IntegrityError:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "A scan schedule with this name already exists"
            ) from None
        audit.record(
            conn,
            principal,
            "scan_schedule.created",
            target_type="scan_schedule",
            target_id=str(row["id"]),
            ip=client_ip(request),
            detail={"name": body.name.strip(), "cron": body.cron_expression, "engine": body.engine},
        )
        out = dict(row)
        out["scope_group_name"] = group["name"]
    return ScheduleOut(**out)


@router.patch("/{schedule_id}")
def update_schedule(
    schedule_id: uuid.UUID,
    body: SchedulePatch,
    request: Request,
    principal: Manager,
) -> ScheduleOut:
    with tenant_tx(engine_of(request), principal) as conn:
        cur = (
            conn.execute(
                text(
                    "SELECT s.*, g.name AS scope_group_name FROM app.scan_schedule s "
                    "JOIN app.scope_group g "
                    "  ON g.tenant_id = s.tenant_id AND g.id = s.scope_group_id "
                    "WHERE s.tenant_id = app.current_tenant() AND s.id = :id"
                ),
                {"id": schedule_id},
            )
            .mappings()
            .first()
        )
        if cur is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan schedule not found")
        cron_expr = (body.cron_expression or cur["cron_expression"]).strip()
        enabled = body.enabled if body.enabled is not None else bool(cur["enabled"])
        try:
            next_run = compute_next_run(cron_expr) if enabled else None
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None
        try:
            row = (
                conn.execute(
                    text(
                        "UPDATE app.scan_schedule SET "
                        "  name = :name, cron_expression = :cron, enabled = :enabled,"
                        "  next_run_at = :next_run, updated_at = now() "
                        "WHERE tenant_id = app.current_tenant() AND id = :id RETURNING *"
                    ),
                    {
                        "id": schedule_id,
                        "name": (body.name or cur["name"]).strip(),
                        "cron": cron_expr,
                        "enabled": enabled,
                        "next_run": next_run,
                    },
                )
                .mappings()
                .one()
            )
        except IntegrityError:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "A scan schedule with this name already exists"
            ) from None
        audit.record(
            conn,
            principal,
            "scan_schedule.updated",
            target_type="scan_schedule",
            target_id=str(schedule_id),
            ip=client_ip(request),
            detail={"enabled": enabled, "cron": cron_expr},
        )
        out = dict(row)
        out["scope_group_name"] = cur["scope_group_name"]
    return ScheduleOut(**out)


@router.delete("/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_schedule(
    schedule_id: uuid.UUID,
    request: Request,
    principal: Manager,
) -> None:
    with tenant_tx(engine_of(request), principal) as conn:
        deleted = conn.execute(
            text(
                "DELETE FROM app.scan_schedule "
                "WHERE tenant_id = app.current_tenant() AND id = :id RETURNING id"
            ),
            {"id": schedule_id},
        ).scalar()
        if deleted is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan schedule not found")
        audit.record(
            conn,
            principal,
            "scan_schedule.deleted",
            target_type="scan_schedule",
            target_id=str(schedule_id),
            ip=client_ip(request),
        )
