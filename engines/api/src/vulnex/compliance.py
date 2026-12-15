"""Security configuration auditing & compliance API (`/api/v1/compliance`).

Aggregates OpenSCAP and Wazuh SCA configuration assessments across CIS Benchmarks,
NIST SP 800-53, NIST CSF, PCI DSS, and ISO/IEC 27001.

IMPORTANT: Automated configuration scans provide technical evidence for control checks and
do NOT constitute formal regulatory certification or legal compliance attestation.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import text

from vulnex import audit
from vulnex.authz import Permission, Principal
from vulnex.db import tenant_tx
from vulnex.deps import client_ip, engine_of, require
from vulnex.engines.base import ComplianceFramework, ComplianceStatus, EngineExecutionError
from vulnex.engines.normalizer import ingest_compliance_assessment
from vulnex.engines.openscap import parse_openscap_arf_xml

router = APIRouter(prefix="/api/v1/compliance", tags=["compliance"])

Reader = Annotated[Principal, Depends(require(Permission.COMPLIANCE_READ))]
Runner = Annotated[Principal, Depends(require(Permission.COMPLIANCE_RUN))]

DISCLAIMER = (
    "Automated scanner results reflect technical configuration checks at the time of assessment "
    "and do not constitute formal regulatory certification or legal compliance."
)


class FrameworkPosture(BaseModel):
    framework: ComplianceFramework
    assessments: int
    passed: int
    failed: int
    not_applicable: int
    unknown: int
    pass_rate_percent: float | None


class ComplianceSummaryOut(BaseModel):
    disclaimer: str
    total_assessments: int
    passed_controls: int
    failed_controls: int
    not_applicable_controls: int
    unknown_controls: int
    overall_pass_rate_percent: float | None
    by_framework: list[FrameworkPosture]
    by_engine: dict[str, int]


class ComplianceAssessmentOut(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID | None
    integration_id: uuid.UUID | None
    source_engine: Literal["openscap", "wazuh"]
    framework: ComplianceFramework
    benchmark_name: str
    benchmark_version: str | None
    profile_name: str | None
    target_host: str
    status: str
    passed_count: int
    failed_count: int
    not_applicable_count: int
    unknown_count: int
    score_percent: float | None
    engine_version: str | None
    assessed_at: datetime


class ComplianceControlOut(BaseModel):
    id: uuid.UUID
    control_id: str
    title: str
    category: str
    status: ComplianceStatus
    severity: str
    description: str
    evidence: dict[str, Any]
    remediation: str
    frameworks: list[str]
    references: list[str]


class ComplianceAssessmentDetailOut(ComplianceAssessmentOut):
    disclaimer: str
    controls: list[ComplianceControlOut]


class ImportArfIn(BaseModel):
    asset_id: uuid.UUID | None = None
    target_host: str = Field(min_length=1, max_length=255)
    arf_xml: str = Field(min_length=20, max_length=10_000_000)


@router.get("/summary")
def compliance_summary(request: Request, principal: Reader) -> ComplianceSummaryOut:
    with tenant_tx(engine_of(request), principal) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT framework, source_engine, count(*) AS cnt,"
                    "  coalesce(sum(passed_count), 0) AS passed,"
                    "  coalesce(sum(failed_count), 0) AS failed,"
                    "  coalesce(sum(not_applicable_count), 0) AS na,"
                    "  coalesce(sum(unknown_count), 0) AS unk "
                    "FROM app.compliance_assessment "
                    "WHERE tenant_id = app.current_tenant() "
                    "GROUP BY framework, source_engine"
                )
            )
            .mappings()
            .all()
        )
    by_fw: dict[str, dict[str, int]] = {}
    by_engine: dict[str, int] = {}
    tot_a = tot_p = tot_f = tot_na = tot_u = 0
    for r in rows:
        fw = str(r["framework"])
        eng = str(r["source_engine"])
        cnt, p, f, na, u = (
            int(r["cnt"]),
            int(r["passed"]),
            int(r["failed"]),
            int(r["na"]),
            int(r["unk"]),
        )
        tot_a += cnt
        tot_p += p
        tot_f += f
        tot_na += na
        tot_u += u
        by_engine[eng] = by_engine.get(eng, 0) + cnt
        bucket = by_fw.setdefault(
            fw, {"assessments": 0, "passed": 0, "failed": 0, "na": 0, "unk": 0}
        )
        bucket["assessments"] += cnt
        bucket["passed"] += p
        bucket["failed"] += f
        bucket["na"] += na
        bucket["unk"] += u

    fw_list: list[FrameworkPosture] = []
    for fw, b in sorted(by_fw.items()):
        ev = b["passed"] + b["failed"]
        fw_list.append(
            FrameworkPosture(
                framework=fw,  # type: ignore[arg-type]
                assessments=b["assessments"],
                passed=b["passed"],
                failed=b["failed"],
                not_applicable=b["na"],
                unknown=b["unk"],
                pass_rate_percent=round((b["passed"] / ev) * 100.0, 2) if ev > 0 else None,
            )
        )
    tot_ev = tot_p + tot_f
    return ComplianceSummaryOut(
        disclaimer=DISCLAIMER,
        total_assessments=tot_a,
        passed_controls=tot_p,
        failed_controls=tot_f,
        not_applicable_controls=tot_na,
        unknown_controls=tot_u,
        overall_pass_rate_percent=round((tot_p / tot_ev) * 100.0, 2) if tot_ev > 0 else None,
        by_framework=fw_list,
        by_engine=by_engine,
    )


@router.get("/assessments")
def list_assessments(
    request: Request,
    principal: Reader,
    framework: Annotated[ComplianceFramework | None, Query()] = None,
    engine: Annotated[Literal["openscap", "wazuh"] | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=100_000)] = 0,
) -> list[ComplianceAssessmentOut]:
    with tenant_tx(engine_of(request), principal) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT id, asset_id, integration_id, source_engine, framework,"
                    "  benchmark_name, benchmark_version, profile_name, target_host, status,"
                    "  passed_count, failed_count, not_applicable_count, unknown_count,"
                    "  score_percent, engine_version, assessed_at "
                    "FROM app.compliance_assessment "
                    "WHERE tenant_id = app.current_tenant() "
                    "AND (CAST(:fw AS text) IS NULL OR framework = CAST(:fw AS text)) "
                    "AND (CAST(:eng AS text) IS NULL OR source_engine = CAST(:eng AS text)) "
                    "ORDER BY assessed_at DESC LIMIT :limit OFFSET :offset"
                ),
                {"fw": framework, "eng": engine, "limit": limit, "offset": offset},
            )
            .mappings()
            .all()
        )
    return [
        ComplianceAssessmentOut(
            **{
                **r,
                "score_percent": float(r["score_percent"])
                if r["score_percent"] is not None
                else None,
            }
        )
        for r in rows
    ]


@router.get("/assessments/{assessment_id}")
def get_assessment(
    assessment_id: uuid.UUID,
    request: Request,
    principal: Reader,
    control_status: Annotated[ComplianceStatus | None, Query(alias="status")] = None,
) -> ComplianceAssessmentDetailOut:
    with tenant_tx(engine_of(request), principal) as conn:
        row = (
            conn.execute(
                text(
                    "SELECT id, asset_id, integration_id, source_engine, framework,"
                    "  benchmark_name, benchmark_version, profile_name, target_host, status,"
                    "  passed_count, failed_count, not_applicable_count, unknown_count,"
                    "  score_percent, engine_version, assessed_at "
                    "FROM app.compliance_assessment "
                    "WHERE tenant_id = app.current_tenant() AND id = :id"
                ),
                {"id": assessment_id},
            )
            .mappings()
            .first()
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Compliance assessment not found")
        ctrls = (
            conn.execute(
                text(
                    "SELECT id, control_id, title, category, status, severity, description,"
                    '  evidence, remediation, frameworks, "references" '
                    "FROM app.compliance_control "
                    "WHERE tenant_id = app.current_tenant() AND assessment_id = :id "
                    "AND (CAST(:st AS text) IS NULL OR status = CAST(:st AS text)) "
                    "ORDER BY CASE status WHEN 'failed' THEN 0 WHEN 'unknown' THEN 1 "
                    "  WHEN 'passed' THEN 2 ELSE 3 END, control_id"
                ),
                {"id": assessment_id, "st": control_status},
            )
            .mappings()
            .all()
        )
    return ComplianceAssessmentDetailOut(
        **{
            **row,
            "score_percent": float(row["score_percent"])
            if row["score_percent"] is not None
            else None,
        },
        disclaimer=DISCLAIMER,
        controls=[
            ComplianceControlOut(
                id=c["id"],
                control_id=c["control_id"],
                title=c["title"],
                category=c["category"],
                status=c["status"],
                severity=c["severity"],
                description=c["description"],
                evidence=dict(c["evidence"] or {}),
                remediation=c["remediation"],
                frameworks=list(c["frameworks"] or []),
                references=list(c["references"] or []),
            )
            for c in ctrls
        ],
    )


@router.post("/import-arf", status_code=status.HTTP_201_CREATED)
def import_openscap_arf(
    body: ImportArfIn,
    request: Request,
    principal: Runner,
) -> ComplianceAssessmentOut:
    """Safely parse and store an OpenSCAP ARF/XCCDF XML compliance report."""
    try:
        parsed = parse_openscap_arf_xml(body.arf_xml, target_host=body.target_host.strip())
    except EngineExecutionError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from None

    with tenant_tx(engine_of(request), principal) as conn:
        if body.asset_id is not None:
            exists = conn.execute(
                text("SELECT 1 FROM app.asset WHERE tenant_id = app.current_tenant() AND id = :id"),
                {"id": body.asset_id},
            ).scalar()
            if not exists:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Asset not found")
        aid = ingest_compliance_assessment(
            conn,
            parsed,
            asset_id=body.asset_id,
            actor_id=principal.user_id,
        )
        audit.record(
            conn,
            principal,
            "compliance.arf_imported",
            target_type="compliance_assessment",
            target_id=str(aid),
            ip=client_ip(request),
            detail={
                "framework": parsed.framework,
                "benchmark": parsed.benchmark_name,
                "controls": len(parsed.controls),
            },
        )
        row = (
            conn.execute(
                text(
                    "SELECT id, asset_id, integration_id, source_engine, framework,"
                    "  benchmark_name, benchmark_version, profile_name, target_host, status,"
                    "  passed_count, failed_count, not_applicable_count, unknown_count,"
                    "  score_percent, engine_version, assessed_at "
                    "FROM app.compliance_assessment "
                    "WHERE tenant_id = app.current_tenant() AND id = :id"
                ),
                {"id": aid},
            )
            .mappings()
            .one()
        )
    return ComplianceAssessmentOut(
        **{
            **row,
            "score_percent": float(row["score_percent"])
            if row["score_percent"] is not None
            else None,
        }
    )
