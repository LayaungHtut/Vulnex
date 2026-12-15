"""Scanner integrations API (`/api/v1/integrations`): configure, health-check, run, import, sync."""

from __future__ import annotations

import logging
import threading
import uuid
from collections.abc import Mapping
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import Connection, Engine, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql.expression import bindparam

from vulnex import audit
from vulnex.authz import Permission, Principal
from vulnex.db import tenant_tx
from vulnex.deps import client_ip, engine_of, require, settings_of
from vulnex.engines.base import (
    EngineConfig,
    EngineConfigError,
    EngineKind,
    EngineScanRequest,
    HealthState,
    validate_endpoint_url,
)
from vulnex.engines.crypto import (
    CredentialError,
    decrypt_credentials,
    derive_key,
    encrypt_credentials,
)
from vulnex.engines.defectdojo import DefectDojoAdapter
from vulnex.engines.normalizer import ingest_compliance_assessment, ingest_normalized_findings
from vulnex.engines.nuclei import parse_nuclei_jsonl
from vulnex.engines.openscap import parse_openscap_arf_xml
from vulnex.engines.openvas import parse_openvas_xml_report
from vulnex.engines.registry import ENGINE_CATALOG, get_adapter
from vulnex.scope import entries_by_group, group_row, is_authorized
from vulnex_worker_protocol.targets import Kind, Target, scope_problem

log = logging.getLogger("vulnex.integrations")

router = APIRouter(prefix="/api/v1/integrations", tags=["integrations"])

Reader = Annotated[Principal, Depends(require(Permission.INTEGRATIONS_READ))]
Manager = Annotated[Principal, Depends(require(Permission.INTEGRATIONS_MANAGE))]
Runner = Annotated[Principal, Depends(require(Permission.SCANS_RUN))]

# In-process semaphore map to enforce per-integration concurrent scan limits.
_CONCURRENCY_LOCK = threading.Lock()
_ACTIVE_RUNS: dict[uuid.UUID, int] = {}


class EngineCatalogItem(BaseModel):
    kind: EngineKind
    display_name: str
    priority: int
    repository_url: str
    purpose: str
    capabilities: list[str]
    credential_fields: list[str]
    requires_endpoint_url: bool


class IntegrationIn(BaseModel):
    engine: EngineKind
    name: str = Field(min_length=1, max_length=120)
    endpoint_url: str = Field(default="", max_length=500)
    config: dict[str, Any] = Field(default_factory=dict)
    credentials: dict[str, str] | None = Field(
        default=None, description="Encrypted at rest; never returned in responses"
    )
    enabled: bool = True
    verify_tls: bool = True
    timeout_seconds: int = Field(default=300, ge=10, le=86400)
    max_concurrent_scans: int = Field(default=2, ge=1, le=32)
    rate_limit_rpm: int = Field(default=60, ge=1, le=6000)


class IntegrationPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    endpoint_url: str | None = Field(default=None, max_length=500)
    config: dict[str, Any] | None = None
    credentials: dict[str, str] | None = None
    enabled: bool | None = None
    verify_tls: bool | None = None
    timeout_seconds: int | None = Field(default=None, ge=10, le=86400)
    max_concurrent_scans: int | None = Field(default=None, ge=1, le=32)
    rate_limit_rpm: int | None = Field(default=None, ge=1, le=6000)


class IntegrationOut(BaseModel):
    id: uuid.UUID
    engine: EngineKind
    name: str
    endpoint_url: str
    config: dict[str, Any]
    credentials_configured: bool
    enabled: bool
    verify_tls: bool
    timeout_seconds: int
    max_concurrent_scans: int
    rate_limit_rpm: int
    health_status: HealthState
    detected_version: str | None
    last_health_check_at: datetime | None
    last_health_error: str | None
    last_sync_at: datetime | None
    created_at: datetime
    updated_at: datetime


class HealthOut(BaseModel):
    integration_id: uuid.UUID
    engine: EngineKind
    status: HealthState
    version: str | None
    latency_ms: float | None
    message: str
    checked_at: datetime


class RunEngineScanIn(BaseModel):
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    intensity: Literal["safe", "standard", "deep"] = "safe"
    options: dict[str, Any] = Field(default_factory=dict)


class RunEngineScanOut(BaseModel):
    integration_id: uuid.UUID
    engine: EngineKind
    status: str
    message: str
    targets: list[str]


class ImportScannerOutputIn(BaseModel):
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)
    format: Literal["openvas_xml", "nuclei_jsonl", "openscap_arf_xml"]
    content: str = Field(min_length=1, max_length=5_000_000)


class ImportScannerOutputOut(BaseModel):
    findings: dict[str, int]
    compliance_assessment_id: uuid.UUID | None = None


def _row_to_out(r: Mapping[Any, Any]) -> IntegrationOut:
    return IntegrationOut(
        id=r["id"],
        engine=r["engine"],
        name=r["name"],
        endpoint_url=r["endpoint_url"],
        config=dict(r["config"] or {}),
        credentials_configured=bool(r["credentials_configured"]),
        enabled=bool(r["enabled"]),
        verify_tls=bool(r["verify_tls"]),
        timeout_seconds=int(r["timeout_seconds"]),
        max_concurrent_scans=int(r["max_concurrent_scans"]),
        rate_limit_rpm=int(r["rate_limit_rpm"]),
        health_status=r["health_status"],
        detected_version=r["detected_version"],
        last_health_check_at=r["last_health_check_at"],
        last_health_error=r["last_health_error"],
        last_sync_at=r["last_sync_at"],
        created_at=r["created_at"],
        updated_at=r["updated_at"],
    )


def _fetch_row(conn: Connection, integration_id: uuid.UUID) -> Mapping[Any, Any]:
    row = (
        conn.execute(
            text(
                "SELECT * FROM app.scanner_integration "
                "WHERE tenant_id = app.current_tenant() AND id = :id"
            ),
            {"id": integration_id},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scanner integration not found")
    return row


def _to_engine_config(row: Mapping[Any, Any], aes_key: bytes) -> EngineConfig:
    creds: dict[str, Any] = {}
    if row["credentials_ciphertext"] is not None:
        try:
            creds = decrypt_credentials(row["credentials_ciphertext"], aes_key)
        except CredentialError as exc:
            raise HTTPException(
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                "Stored credentials could not be decrypted; reconfigure integration credentials",
            ) from exc
    return EngineConfig(
        integration_id=str(row["id"]),
        engine=row["engine"],
        name=row["name"],
        endpoint_url=row["endpoint_url"],
        config=dict(row["config"] or {}),
        credentials=creds,
        verify_tls=bool(row["verify_tls"]),
        timeout_seconds=int(row["timeout_seconds"]),
        max_concurrent_scans=int(row["max_concurrent_scans"]),
        rate_limit_rpm=int(row["rate_limit_rpm"]),
    )


@router.get("/catalog")
def list_catalog(_: Reader) -> list[EngineCatalogItem]:
    """List supported open-source scanning & compliance engines in recommended priority order."""
    return [
        EngineCatalogItem(
            kind=d.kind,
            display_name=d.display_name,
            priority=d.priority,
            repository_url=d.repository_url,
            purpose=d.purpose,
            capabilities=list(d.capabilities),
            credential_fields=list(d.credential_fields),
            requires_endpoint_url=d.requires_endpoint_url,
        )
        for d in sorted(ENGINE_CATALOG.values(), key=lambda x: x.priority)
    ]


@router.get("")
def list_integrations(request: Request, principal: Reader) -> list[IntegrationOut]:
    with tenant_tx(engine_of(request), principal) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT * FROM app.scanner_integration "
                    "WHERE tenant_id = app.current_tenant() ORDER BY engine, name"
                )
            )
            .mappings()
            .all()
        )
    return [_row_to_out(r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_integration(
    body: IntegrationIn,
    request: Request,
    principal: Manager,
) -> IntegrationOut:
    desc = ENGINE_CATALOG[body.engine]
    try:
        endpoint_url = validate_endpoint_url(
            body.endpoint_url, allow_empty=not desc.requires_endpoint_url
        )
    except EngineConfigError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None

    aes_key = derive_key(settings_of(request).credentials_secret)
    cleaned_creds = {k: v for k, v in (body.credentials or {}).items() if v}
    ciphertext = encrypt_credentials(cleaned_creds, aes_key) if cleaned_creds else None

    with tenant_tx(engine_of(request), principal) as conn:
        try:
            row = (
                conn.execute(
                    text(
                        "INSERT INTO app.scanner_integration ("
                        "  tenant_id, engine, name, endpoint_url, config,"
                        "  credentials_ciphertext, credentials_configured, enabled, verify_tls,"
                        "  timeout_seconds, max_concurrent_scans, rate_limit_rpm, created_by"
                        ") VALUES ("
                        "  app.current_tenant(), :engine, :name, :endpoint_url, :config,"
                        "  :ct, :cc, :enabled, :verify_tls, :timeout, :max_conc, :rpm, :by"
                        ") RETURNING *"
                    ).bindparams(bindparam("config", type_=JSONB)),
                    {
                        "engine": body.engine,
                        "name": body.name.strip(),
                        "endpoint_url": endpoint_url,
                        "config": body.config,
                        "ct": ciphertext,
                        "cc": bool(cleaned_creds),
                        "enabled": body.enabled,
                        "verify_tls": body.verify_tls,
                        "timeout": body.timeout_seconds,
                        "max_conc": body.max_concurrent_scans,
                        "rpm": body.rate_limit_rpm,
                        "by": principal.user_id,
                    },
                )
                .mappings()
                .one()
            )
        except IntegrityError:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "An integration with this name already exists"
            ) from None
        audit.record(
            conn,
            principal,
            "integration.created",
            target_type="scanner_integration",
            target_id=str(row["id"]),
            ip=client_ip(request),
            detail={"engine": body.engine, "name": body.name.strip()},
        )
    return _row_to_out(row)


@router.get("/{integration_id}")
def get_integration(
    integration_id: uuid.UUID,
    request: Request,
    principal: Reader,
) -> IntegrationOut:
    with tenant_tx(engine_of(request), principal) as conn:
        return _row_to_out(_fetch_row(conn, integration_id))


@router.patch("/{integration_id}")
def update_integration(
    integration_id: uuid.UUID,
    body: IntegrationPatch,
    request: Request,
    principal: Manager,
) -> IntegrationOut:
    aes_key = derive_key(settings_of(request).credentials_secret)
    with tenant_tx(engine_of(request), principal) as conn:
        current = _fetch_row(conn, integration_id)
        desc = ENGINE_CATALOG[current["engine"]]
        endpoint_url = current["endpoint_url"]
        if body.endpoint_url is not None:
            try:
                endpoint_url = validate_endpoint_url(
                    body.endpoint_url, allow_empty=not desc.requires_endpoint_url
                )
            except EngineConfigError as exc:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None

        ciphertext = current["credentials_ciphertext"]
        creds_configured = bool(current["credentials_configured"])
        if body.credentials is not None:
            cleaned = {k: v for k, v in body.credentials.items() if v}
            ciphertext = encrypt_credentials(cleaned, aes_key) if cleaned else None
            creds_configured = bool(cleaned)

        try:
            row = (
                conn.execute(
                    text(
                        "UPDATE app.scanner_integration SET "
                        "  name = :name, endpoint_url = :endpoint_url, config = :config,"
                        "  credentials_ciphertext = :ct, credentials_configured = :cc,"
                        "  enabled = :enabled, verify_tls = :verify_tls,"
                        "  timeout_seconds = :timeout, max_concurrent_scans = :max_conc,"
                        "  rate_limit_rpm = :rpm, updated_at = now() "
                        "WHERE tenant_id = app.current_tenant() AND id = :id RETURNING *"
                    ).bindparams(bindparam("config", type_=JSONB)),
                    {
                        "id": integration_id,
                        "name": (body.name or current["name"]).strip(),
                        "endpoint_url": endpoint_url,
                        "config": body.config if body.config is not None else current["config"],
                        "ct": ciphertext,
                        "cc": creds_configured,
                        "enabled": body.enabled if body.enabled is not None else current["enabled"],
                        "verify_tls": body.verify_tls
                        if body.verify_tls is not None
                        else current["verify_tls"],
                        "timeout": body.timeout_seconds or current["timeout_seconds"],
                        "max_conc": body.max_concurrent_scans or current["max_concurrent_scans"],
                        "rpm": body.rate_limit_rpm or current["rate_limit_rpm"],
                    },
                )
                .mappings()
                .one()
            )
        except IntegrityError:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "An integration with this name already exists"
            ) from None
        audit.record(
            conn,
            principal,
            "integration.updated",
            target_type="scanner_integration",
            target_id=str(integration_id),
            ip=client_ip(request),
            detail={"engine": current["engine"]},
        )
    return _row_to_out(row)


@router.delete("/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_integration(
    integration_id: uuid.UUID,
    request: Request,
    principal: Manager,
) -> None:
    with tenant_tx(engine_of(request), principal) as conn:
        row = _fetch_row(conn, integration_id)
        conn.execute(
            text(
                "DELETE FROM app.scanner_integration "
                "WHERE tenant_id = app.current_tenant() AND id = :id"
            ),
            {"id": integration_id},
        )
        audit.record(
            conn,
            principal,
            "integration.deleted",
            target_type="scanner_integration",
            target_id=str(integration_id),
            ip=client_ip(request),
            detail={"engine": row["engine"], "name": row["name"]},
        )


@router.post("/{integration_id}/health")
def check_integration_health(
    integration_id: uuid.UUID,
    request: Request,
    principal: Reader,
) -> HealthOut:
    """Perform a live connection & version check against the configured scanner engine."""
    aes_key = derive_key(settings_of(request).credentials_secret)
    with tenant_tx(engine_of(request), principal) as conn:
        row = _fetch_row(conn, integration_id)
        cfg = _to_engine_config(row, aes_key)

    adapter = get_adapter(cfg)
    health = adapter.check_health()

    with tenant_tx(engine_of(request), principal) as conn:
        conn.execute(
            text(
                "UPDATE app.scanner_integration SET "
                "  health_status = :hs, detected_version = :ver,"
                "  last_health_check_at = :at, last_health_error = :err, updated_at = now() "
                "WHERE tenant_id = app.current_tenant() AND id = :id"
            ),
            {
                "id": integration_id,
                "hs": health.status,
                "ver": health.version[:120] if health.version else None,
                "at": health.checked_at,
                "err": None if health.status == "healthy" else health.message[:1000],
            },
        )
    return HealthOut(
        integration_id=integration_id,
        engine=cfg.engine,
        status=health.status,
        version=health.version,
        latency_ms=health.latency_ms,
        message=health.message,
        checked_at=health.checked_at,
    )


def _validate_assets_and_scope(
    conn: Connection,
    asset_ids: list[uuid.UUID],
) -> tuple[list[Mapping[str, Any]], list[Any]]:
    unique_ids = sorted(set(asset_ids))
    assets = (
        conn.execute(
            text(
                "SELECT id, scope_group_id, kind, target, criticality, status FROM app.asset "
                "WHERE tenant_id = app.current_tenant() AND id = ANY(:ids) ORDER BY id"
            ),
            {"ids": unique_ids},
        )
        .mappings()
        .all()
    )
    if len(assets) != len(unique_ids):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "One or more assets were not found")
    if any(a["status"] != "active" for a in assets):
        raise HTTPException(status.HTTP_409_CONFLICT, "Retired assets cannot be assessed")
    groups = {a["scope_group_id"] for a in assets}
    if len(groups) != 1:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            "All assets in one assessment must belong to the same scope group",
        )
    group_id = groups.pop()
    group = group_row(conn, group_id, lock=True)
    entries = entries_by_group(conn).get(group_id, [])
    if not is_authorized(group["attested_digest"], entries):  # type: ignore[arg-type]
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "The scope group is not authorized for its current entries; authorize it first",
        )
    for a in assets:
        target = Target(Kind(a["kind"]), str(a["target"]))
        prob = scope_problem(target, entries)
        if prob:
            raise HTTPException(status.HTTP_409_CONFLICT, f"{a['target']}: {prob}")
    return [dict(a) for a in assets], entries


def _run_engine_background(
    db_engine: Engine,
    principal: Principal,
    integration_id: uuid.UUID,
    cfg: EngineConfig,
    assets: list[dict[str, Any]],
    scope_entries: list[Any],
    intensity: Literal["safe", "standard", "deep"],
    options: dict[str, Any],
) -> None:
    try:
        adapter = get_adapter(cfg)
        targets = [str(a["target"]) for a in assets]
        result = adapter.run_scan(
            EngineScanRequest(
                targets=targets,
                scope_entries=scope_entries,
                intensity=intensity,
                timeout_seconds=cfg.timeout_seconds,
                options=options,
            )
        )
        assets_by_target = {str(a["target"]).lower(): a for a in assets}
        with tenant_tx(db_engine, principal) as conn:
            f_counts = ingest_normalized_findings(
                conn,
                result.findings,
                assets_by_target,
                engine_version=result.engine_version,
            )
            assessment_ids: list[str] = []
            for comp in result.compliance_assessments:
                matched_asset = assets_by_target.get(comp.target_host.lower())
                aid = ingest_compliance_assessment(
                    conn,
                    comp,
                    asset_id=matched_asset["id"] if matched_asset else None,
                    integration_id=integration_id,
                    actor_id=principal.user_id,
                )
                assessment_ids.append(str(aid))
            conn.execute(
                text(
                    "UPDATE app.scanner_integration SET "
                    "  last_sync_at = now(), "
                    "  health_status = CASE WHEN :ok THEN 'healthy' ELSE 'degraded' END,"
                    "  last_health_error = :err, updated_at = now() "
                    "WHERE tenant_id = app.current_tenant() AND id = :id"
                ),
                {
                    "id": integration_id,
                    "ok": result.status == "completed",
                    "err": result.error[:1000] if result.error else None,
                },
            )
            audit.record(
                conn,
                principal,
                "integration.scan_finished",
                target_type="scanner_integration",
                target_id=str(integration_id),
                detail={
                    "engine": cfg.engine,
                    "status": result.status,
                    "findings": f_counts,
                    "compliance_assessments": len(assessment_ids),
                    "error": result.error,
                },
            )
    except Exception:
        log.exception(
            "background engine scan failed", extra={"fields": {"id": str(integration_id)}}
        )
    finally:
        with _CONCURRENCY_LOCK:
            _ACTIVE_RUNS[integration_id] = max(0, _ACTIVE_RUNS.get(integration_id, 1) - 1)


@router.post("/{integration_id}/run", status_code=status.HTTP_202_ACCEPTED)
def run_integration_scan(
    integration_id: uuid.UUID,
    body: RunEngineScanIn,
    request: Request,
    principal: Runner,
) -> RunEngineScanOut:
    """Launch an authorized assessment on an external scanning engine in the background."""
    aes_key = derive_key(settings_of(request).credentials_secret)
    db_engine = engine_of(request)
    with tenant_tx(db_engine, principal) as conn:
        row = _fetch_row(conn, integration_id)
        if not row["enabled"]:
            raise HTTPException(status.HTTP_409_CONFLICT, "This scanner integration is disabled")
        cfg = _to_engine_config(row, aes_key)
        assets, entries = _validate_assets_and_scope(conn, body.asset_ids)
        with _CONCURRENCY_LOCK:
            active = _ACTIVE_RUNS.get(integration_id, 0)
            if active >= cfg.max_concurrent_scans:
                raise HTTPException(
                    status.HTTP_429_TOO_MANY_REQUESTS,
                    f"Concurrent scan limit ({cfg.max_concurrent_scans}) reached for this engine",
                )
            _ACTIVE_RUNS[integration_id] = active + 1
        targets = [str(a["target"]) for a in assets]
        audit.record(
            conn,
            principal,
            "integration.scan_started",
            target_type="scanner_integration",
            target_id=str(integration_id),
            ip=client_ip(request),
            detail={"engine": cfg.engine, "targets": targets, "intensity": body.intensity},
        )

    thread = threading.Thread(
        target=_run_engine_background,
        args=(
            db_engine,
            principal,
            integration_id,
            cfg,
            assets,
            entries,
            body.intensity,
            body.options,
        ),
        daemon=True,
        name=f"engine-{cfg.engine}-{integration_id.hex[:8]}",
    )
    thread.start()
    return RunEngineScanOut(
        integration_id=integration_id,
        engine=cfg.engine,
        status="running",
        message=f"Authorized {cfg.engine} assessment started in background",
        targets=targets,
    )


@router.post("/{integration_id}/import")
def import_scanner_output(
    integration_id: uuid.UUID,
    body: ImportScannerOutputIn,
    request: Request,
    principal: Runner,
) -> ImportScannerOutputOut:
    """Parse and ingest an OpenVAS XML, Nuclei JSONL, or OpenSCAP ARF XML report."""
    with tenant_tx(engine_of(request), principal) as conn:
        row = _fetch_row(conn, integration_id)
        assets, _ = _validate_assets_and_scope(conn, body.asset_ids)
        assets_by_target = {str(a["target"]).lower(): a for a in assets}
        allowed = {str(a["target"]) for a in assets}

        comp_id: uuid.UUID | None = None
        if body.format == "openvas_xml":
            parsed = parse_openvas_xml_report(body.content, allowed_targets=allowed)
            f_counts = ingest_normalized_findings(conn, parsed, assets_by_target)
        elif body.format == "nuclei_jsonl":
            parsed = parse_nuclei_jsonl(body.content, allowed_targets=allowed)
            f_counts = ingest_normalized_findings(conn, parsed, assets_by_target)
        else:
            assessment = parse_openscap_arf_xml(body.content, target_host=str(assets[0]["target"]))
            comp_id = ingest_compliance_assessment(
                conn,
                assessment,
                asset_id=assets[0]["id"],
                integration_id=integration_id,
                actor_id=principal.user_id,
            )
            f_counts = {"new": 0, "updated": 0, "reopened": 0, "dropped": 0}

        conn.execute(
            text(
                "UPDATE app.scanner_integration SET last_sync_at = now(), updated_at = now() "
                "WHERE tenant_id = app.current_tenant() AND id = :id"
            ),
            {"id": integration_id},
        )
        audit.record(
            conn,
            principal,
            "integration.report_imported",
            target_type="scanner_integration",
            target_id=str(integration_id),
            ip=client_ip(request),
            detail={
                "engine": row["engine"],
                "format": body.format,
                "findings": f_counts,
                "compliance_assessment_id": str(comp_id) if comp_id else None,
            },
        )
    return ImportScannerOutputOut(findings=f_counts, compliance_assessment_id=comp_id)


@router.post("/{integration_id}/push-defectdojo")
def push_to_defectdojo(
    integration_id: uuid.UUID,
    request: Request,
    principal: Runner,
) -> dict[str, Any]:
    """Push active tenant findings to a configured DefectDojo integration."""
    aes_key = derive_key(settings_of(request).credentials_secret)
    with tenant_tx(engine_of(request), principal) as conn:
        row = _fetch_row(conn, integration_id)
        if row["engine"] != "defectdojo":
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                "Target integration must be a DefectDojo integration",
            )
        cfg = _to_engine_config(row, aes_key)
        finding_rows = (
            conn.execute(
                text(
                    "SELECT id, title, explanation, severity, remediation, cves, status, "
                    "confidence, dedupe_key FROM app.finding "
                    "WHERE tenant_id = app.current_tenant() "
                    "AND status IN ('open', 'triaged', 'in_remediation', 'fix_claimed') "
                    "ORDER BY risk_score DESC LIMIT 500"
                )
            )
            .mappings()
            .all()
        )

    adapter = DefectDojoAdapter(cfg)
    try:
        res = adapter.push_findings([dict(r) for r in finding_rows])
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from None

    with tenant_tx(engine_of(request), principal) as conn:
        conn.execute(
            text(
                "UPDATE app.scanner_integration SET last_sync_at = now(), updated_at = now() "
                "WHERE tenant_id = app.current_tenant() AND id = :id"
            ),
            {"id": integration_id},
        )
        audit.record(
            conn,
            principal,
            "integration.defectdojo_pushed",
            target_type="scanner_integration",
            target_id=str(integration_id),
            ip=client_ip(request),
            detail={"exported_count": len(finding_rows)},
        )
    return {"exported": len(finding_rows), "defectdojo_response": res}
