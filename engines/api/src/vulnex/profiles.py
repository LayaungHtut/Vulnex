"""Reusable scan profiles API (`/api/v1/scan-profiles`)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql.expression import bindparam

from vulnex import audit
from vulnex.authz import Permission, Principal
from vulnex.db import tenant_tx
from vulnex.deps import client_ip, engine_of, require

router = APIRouter(prefix="/api/v1/scan-profiles", tags=["scan-profiles"])

Reader = Annotated[Principal, Depends(require(Permission.SCANS_READ))]
Manager = Annotated[Principal, Depends(require(Permission.SCANS_RUN))]

ProfileEngine = Literal["builtin", "openvas", "wazuh", "openscap", "nuclei"]
Intensity = Literal["safe", "standard", "deep"]


class ScanProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=1000)
    engine: ProfileEngine = "builtin"
    intensity: Intensity = "safe"
    options: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: int = Field(default=1800, ge=30, le=86400)
    is_default: bool = False


class ScanProfilePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    intensity: Intensity | None = None
    options: dict[str, Any] | None = None
    timeout_seconds: int | None = Field(default=None, ge=30, le=86400)
    is_default: bool | None = None


class ScanProfileOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    engine: ProfileEngine
    intensity: Intensity
    options: dict[str, Any]
    timeout_seconds: int
    is_default: bool
    created_at: datetime
    updated_at: datetime


@router.get("")
def list_profiles(request: Request, principal: Reader) -> list[ScanProfileOut]:
    with tenant_tx(engine_of(request), principal) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT id, name, description, engine, intensity, options, timeout_seconds,"
                    "  is_default, created_at, updated_at "
                    "FROM app.scan_profile WHERE tenant_id = app.current_tenant() "
                    "ORDER BY is_default DESC, engine, name"
                )
            )
            .mappings()
            .all()
        )
    return [ScanProfileOut(**r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_profile(
    body: ScanProfileIn,
    request: Request,
    principal: Manager,
) -> ScanProfileOut:
    with tenant_tx(engine_of(request), principal) as conn:
        try:
            row = (
                conn.execute(
                    text(
                        "INSERT INTO app.scan_profile ("
                        "  tenant_id, name, description, engine, intensity, options,"
                        "  timeout_seconds, is_default, created_by"
                        ") VALUES ("
                        "  app.current_tenant(), :name, :desc, :engine, :intensity, :options,"
                        "  :timeout, :is_default, :by"
                        ") RETURNING id, name, description, engine, intensity, options,"
                        "  timeout_seconds, is_default, created_at, updated_at"
                    ).bindparams(bindparam("options", type_=JSONB)),
                    {
                        "name": body.name.strip(),
                        "desc": body.description.strip(),
                        "engine": body.engine,
                        "intensity": body.intensity,
                        "options": body.options,
                        "timeout": body.timeout_seconds,
                        "is_default": body.is_default,
                        "by": principal.user_id,
                    },
                )
                .mappings()
                .one()
            )
        except IntegrityError:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "A scan profile with this name already exists"
            ) from None
        audit.record(
            conn,
            principal,
            "scan_profile.created",
            target_type="scan_profile",
            target_id=str(row["id"]),
            ip=client_ip(request),
            detail={"name": body.name.strip(), "engine": body.engine, "intensity": body.intensity},
        )
    return ScanProfileOut(**row)


@router.patch("/{profile_id}")
def update_profile(
    profile_id: uuid.UUID,
    body: ScanProfilePatch,
    request: Request,
    principal: Manager,
) -> ScanProfileOut:
    with tenant_tx(engine_of(request), principal) as conn:
        cur = (
            conn.execute(
                text(
                    "SELECT * FROM app.scan_profile "
                    "WHERE tenant_id = app.current_tenant() AND id = :id"
                ),
                {"id": profile_id},
            )
            .mappings()
            .first()
        )
        if cur is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan profile not found")
        try:
            row = (
                conn.execute(
                    text(
                        "UPDATE app.scan_profile SET "
                        "  name = :name, description = :desc, intensity = :intensity,"
                        "  options = :options, timeout_seconds = :timeout,"
                        "  is_default = :is_default, updated_at = now() "
                        "WHERE tenant_id = app.current_tenant() AND id = :id "
                        "RETURNING id, name, description, engine, intensity, options,"
                        "  timeout_seconds, is_default, created_at, updated_at"
                    ).bindparams(bindparam("options", type_=JSONB)),
                    {
                        "id": profile_id,
                        "name": (body.name or cur["name"]).strip(),
                        "desc": body.description.strip()
                        if body.description is not None
                        else cur["description"],
                        "intensity": body.intensity or cur["intensity"],
                        "options": body.options if body.options is not None else cur["options"],
                        "timeout": body.timeout_seconds or cur["timeout_seconds"],
                        "is_default": body.is_default
                        if body.is_default is not None
                        else cur["is_default"],
                    },
                )
                .mappings()
                .one()
            )
        except IntegrityError:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "A scan profile with this name already exists"
            ) from None
        audit.record(
            conn,
            principal,
            "scan_profile.updated",
            target_type="scan_profile",
            target_id=str(profile_id),
            ip=client_ip(request),
        )
    return ScanProfileOut(**row)


@router.delete("/{profile_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_profile(
    profile_id: uuid.UUID,
    request: Request,
    principal: Manager,
) -> None:
    with tenant_tx(engine_of(request), principal) as conn:
        deleted = conn.execute(
            text(
                "DELETE FROM app.scan_profile "
                "WHERE tenant_id = app.current_tenant() AND id = :id RETURNING id"
            ),
            {"id": profile_id},
        ).scalar()
        if deleted is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan profile not found")
        audit.record(
            conn,
            principal,
            "scan_profile.deleted",
            target_type="scan_profile",
            target_id=str(profile_id),
            ip=client_ip(request),
        )
