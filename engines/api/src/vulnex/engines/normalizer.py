"""Result normalization and deduplication pipeline for multi-engine findings & compliance."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Connection, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql.expression import bindparam

from vulnex import intel, risk
from vulnex.engines.base import NormalizedComplianceAssessment, NormalizedFinding

CLOSED_BY_SCAN = ("resolved", "closed_unverified")


def _record_finding_event(
    conn: Connection,
    finding_id: uuid.UUID,
    kind: str,
    *,
    actor: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    conn.execute(
        text(
            "INSERT INTO app.finding_event (tenant_id, finding_id, kind, actor_id, scan_id, "
            "detail) VALUES (app.current_tenant(), :f, :k, :a, :s, :d)"
        ).bindparams(bindparam("d", type_=JSONB)),
        {"f": finding_id, "k": kind, "a": actor, "s": scan_id, "d": detail or {}},
    )


def ingest_normalized_findings(
    conn: Connection,
    findings: list[NormalizedFinding],
    assets_by_target: Mapping[str, Mapping[str, Any]],
    *,
    scan_id: uuid.UUID | None = None,
    engine_version: str | None = None,
) -> dict[str, int]:
    """Normalize, enrich with KEV/EPSS, score with risk-v0.1, and deduplicate into `app.finding`.

    Findings whose target does not match an authorized asset in `assets_by_target` are dropped
    and counted (defense in depth against out-of-scope scanner output).
    """
    counts = {"new": 0, "updated": 0, "reopened": 0, "dropped": 0}
    if not findings:
        return counts

    all_cves = sorted({cve for f in findings for cve in f.cves})
    cve_meta = intel.cve_details(conn, all_cves) if all_cves else {}

    for f in findings:
        asset = assets_by_target.get(f.target.lower()) or assets_by_target.get(f.target)
        if asset is None:
            counts["dropped"] += 1
            continue

        asset_id: uuid.UUID = asset["id"]
        criticality = str(asset.get("criticality") or "medium")
        dedupe_key = f.dedupe_key

        # Enrich KEV / EPSS / CVSS from local intel tables if available.
        kev = any(bool(cve_meta.get(c, {}).get("kev")) for c in f.cves)
        epss_vals = [
            float(cve_meta[c]["epss"])
            for c in f.cves
            if c in cve_meta and cve_meta[c].get("epss") is not None
        ]
        epss = round(max(epss_vals), 5) if epss_vals else None
        address = f.address or (f.target if _looks_ipv4(f.target) else None)
        risk_eval = risk.score(
            severity=f.cvss_score,
            severity_source=f"{f.source_engine}:{f.cvss_version or 'cvss'}",
            kev=kev,
            epss=epss,
            address=address or "10.0.0.1",
            criticality=criticality,
        )

        existing = (
            conn.execute(
                text(
                    "SELECT id, status FROM app.finding "
                    "WHERE tenant_id = app.current_tenant() AND dedupe_key = :dk FOR UPDATE"
                ),
                {"dk": dedupe_key},
            )
            .mappings()
            .first()
        )

        now = f.detected_at or datetime.now(UTC)
        detail_payload = dict(f.evidence)
        detail_payload["source_engine"] = f.source_engine
        if f.affected_component:
            detail_payload["affected_component"] = f.affected_component

        if existing is None:
            fid = conn.execute(
                text(
                    "INSERT INTO app.finding ("
                    "  tenant_id, asset_id, address, port, check_id, check_version, dedupe_key,"
                    "  title, category, severity, severity_score, severity_source, confidence,"
                    '  status, cves, cwes, "references", affected_component, cvss_version,'
                    "  source_engine, raw_evidence, kev, epss, explanation, remediation, detail,"
                    "  risk_score, risk_band, risk_model, risk_factors,"
                    "  first_seen_at, last_seen_at, last_scan_id"
                    ") VALUES ("
                    "  app.current_tenant(), :asset_id, CAST(:address AS inet), :port, :check_id,"
                    "  :check_version, :dedupe_key, :title, :category, :severity, :severity_score,"
                    "  :severity_source, :confidence, 'open', :cves, :cwes, :refs,"
                    "  :affected_component, :cvss_version, :source_engine, :raw_evidence,"
                    "  :kev, :epss, :explanation, :remediation, :detail,"
                    "  :risk_score, :risk_band, :risk_model, :risk_factors,"
                    "  :now, :now, :scan_id"
                    ") RETURNING id"
                ).bindparams(
                    bindparam("refs", type_=JSONB),
                    bindparam("raw_evidence", type_=JSONB),
                    bindparam("detail", type_=JSONB),
                    bindparam("risk_factors", type_=JSONB),
                ),
                {
                    "asset_id": asset_id,
                    "address": address,
                    "port": f.port,
                    "check_id": f.check_id[:100],
                    "check_version": (engine_version or f.source_engine)[:50],
                    "dedupe_key": dedupe_key[:300],
                    "title": f.title[:300],
                    "category": f.category,
                    "severity": f.severity,
                    "severity_score": round(f.cvss_score, 1),
                    "severity_source": f.source_engine[:100],
                    "confidence": f.confidence,
                    "cves": f.cves,
                    "cwes": f.cwes,
                    "refs": f.references[:20],
                    "affected_component": f.affected_component[:250]
                    if f.affected_component
                    else None,
                    "cvss_version": f.cvss_version[:20] if f.cvss_version else None,
                    "source_engine": f.source_engine,
                    "raw_evidence": f.raw_output,
                    "kev": kev,
                    "epss": epss,
                    "explanation": f.description[:4000],
                    "remediation": f.remediation[:4000],
                    "detail": detail_payload,
                    "risk_score": risk_eval["score"],
                    "risk_band": risk_eval["band"],
                    "risk_model": risk_eval["model"],
                    "risk_factors": risk_eval,
                    "now": now,
                    "scan_id": scan_id,
                },
            ).scalar_one()
            _record_finding_event(
                conn,
                fid,
                "detected",
                scan_id=scan_id,
                detail={"source_engine": f.source_engine, "severity": f.severity},
            )
            counts["new"] += 1
        else:
            fid = existing["id"]
            reopened = existing["status"] in CLOSED_BY_SCAN
            conn.execute(
                text(
                    "UPDATE app.finding SET "
                    "  title = :title, severity = :severity, severity_score = :severity_score,"
                    "  confidence = :confidence, cves = :cves, cwes = :cwes,"
                    '  "references" = :refs, affected_component = :affected_component,'
                    "  cvss_version = :cvss_version, raw_evidence = :raw_evidence,"
                    "  kev = :kev, epss = :epss, explanation = :explanation,"
                    "  remediation = :remediation, detail = :detail,"
                    "  risk_score = :risk_score, risk_band = :risk_band,"
                    "  risk_model = :risk_model, risk_factors = :risk_factors,"
                    "  last_seen_at = greatest(last_seen_at, :now),"
                    "  last_scan_id = coalesce(:scan_id, last_scan_id),"
                    "  not_observed_since = NULL,"
                    "  status = CASE WHEN :reopened THEN 'open' ELSE status END,"
                    "  resolved_at = CASE WHEN :reopened THEN NULL ELSE resolved_at END,"
                    "  reopen_count = reopen_count + CASE WHEN :reopened THEN 1 ELSE 0 END,"
                    "  status_changed_at = "
                    "CASE WHEN :reopened THEN now() ELSE status_changed_at END,"
                    "  updated_at = now() "
                    "WHERE id = :fid"
                ).bindparams(
                    bindparam("refs", type_=JSONB),
                    bindparam("raw_evidence", type_=JSONB),
                    bindparam("detail", type_=JSONB),
                    bindparam("risk_factors", type_=JSONB),
                ),
                {
                    "fid": fid,
                    "title": f.title[:300],
                    "severity": f.severity,
                    "severity_score": round(f.cvss_score, 1),
                    "confidence": f.confidence,
                    "cves": f.cves,
                    "cwes": f.cwes,
                    "refs": f.references[:20],
                    "affected_component": f.affected_component[:250]
                    if f.affected_component
                    else None,
                    "cvss_version": f.cvss_version[:20] if f.cvss_version else None,
                    "raw_evidence": f.raw_output,
                    "kev": kev,
                    "epss": epss,
                    "explanation": f.description[:4000],
                    "remediation": f.remediation[:4000],
                    "detail": detail_payload,
                    "risk_score": risk_eval["score"],
                    "risk_band": risk_eval["band"],
                    "risk_model": risk_eval["model"],
                    "risk_factors": risk_eval,
                    "now": now,
                    "scan_id": scan_id,
                    "reopened": reopened,
                },
            )
            if reopened:
                _record_finding_event(
                    conn,
                    fid,
                    "reopened",
                    scan_id=scan_id,
                    detail={
                        "source_engine": f.source_engine,
                        "previous_status": existing["status"],
                    },
                )
                counts["reopened"] += 1
            else:
                _record_finding_event(
                    conn,
                    fid,
                    "observed",
                    scan_id=scan_id,
                    detail={"source_engine": f.source_engine},
                )
                counts["updated"] += 1

    return counts


def ingest_compliance_assessment(
    conn: Connection,
    assessment: NormalizedComplianceAssessment,
    *,
    asset_id: uuid.UUID | None = None,
    integration_id: uuid.UUID | None = None,
    actor_id: uuid.UUID | None = None,
) -> uuid.UUID:
    """Persist a normalized OpenSCAP or Wazuh SCA compliance assessment and its controls."""
    passed = sum(1 for c in assessment.controls if c.status == "passed")
    failed = sum(1 for c in assessment.controls if c.status == "failed")
    not_applicable = sum(1 for c in assessment.controls if c.status == "not_applicable")
    unknown = sum(1 for c in assessment.controls if c.status == "unknown")
    evaluated = passed + failed
    score_pct = round((passed / evaluated) * 100.0, 2) if evaluated > 0 else None

    assessment_id: uuid.UUID = conn.execute(
        text(
            "INSERT INTO app.compliance_assessment ("
            "  tenant_id, asset_id, integration_id, source_engine, framework,"
            "  benchmark_name, benchmark_version, profile_name, target_host, status,"
            "  passed_count, failed_count, not_applicable_count, unknown_count,"
            "  score_percent, engine_version, raw_summary, assessed_at, created_by"
            ") VALUES ("
            "  app.current_tenant(), :asset_id, :integration_id, :source_engine, :framework,"
            "  :benchmark_name, :benchmark_version, :profile_name, :target_host, 'completed',"
            "  :passed, :failed, :na, :unknown, :score, :engine_version, :raw_summary,"
            "  :assessed_at, :created_by"
            ") RETURNING id"
        ).bindparams(bindparam("raw_summary", type_=JSONB)),
        {
            "asset_id": asset_id,
            "integration_id": integration_id,
            "source_engine": assessment.source_engine,
            "framework": assessment.framework,
            "benchmark_name": assessment.benchmark_name[:300],
            "benchmark_version": assessment.benchmark_version[:100]
            if assessment.benchmark_version
            else None,
            "profile_name": assessment.profile_name[:200] if assessment.profile_name else None,
            "target_host": assessment.target_host[:255],
            "passed": passed,
            "failed": failed,
            "na": not_applicable,
            "unknown": unknown,
            "score": score_pct,
            "engine_version": assessment.engine_version[:120]
            if assessment.engine_version
            else None,
            "raw_summary": assessment.raw_summary,
            "assessed_at": assessment.assessed_at,
            "created_by": actor_id,
        },
    ).scalar_one()

    for ctrl in assessment.controls:
        conn.execute(
            text(
                "INSERT INTO app.compliance_control ("
                "  tenant_id, assessment_id, control_id, title, category, status, severity,"
                '  description, evidence, remediation, frameworks, "references"'
                ") VALUES ("
                "  app.current_tenant(), :aid, :cid, :title, :category, :status, :severity,"
                "  :desc, :evidence, :remediation, :frameworks, :refs"
                ")"
            ).bindparams(
                bindparam("evidence", type_=JSONB),
                bindparam("refs", type_=JSONB),
            ),
            {
                "aid": assessment_id,
                "cid": ctrl.control_id[:200],
                "title": ctrl.title[:400],
                "category": ctrl.category[:100],
                "status": ctrl.status,
                "severity": ctrl.severity,
                "desc": ctrl.description[:4000],
                "evidence": ctrl.evidence,
                "remediation": ctrl.remediation[:4000],
                "frameworks": ctrl.frameworks[:20],
                "refs": ctrl.references[:20],
            },
        )

    return assessment_id


def _looks_ipv4(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)
