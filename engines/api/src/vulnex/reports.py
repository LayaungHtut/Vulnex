"""Security assessment reporting API (`/api/v1/reports`) with JSON, CSV, HTML, and PDF export."""

from __future__ import annotations

import csv
import html
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql.expression import bindparam

from vulnex import __version__, audit
from vulnex.authz import Permission, Principal
from vulnex.compliance import DISCLAIMER as COMPLIANCE_DISCLAIMER
from vulnex.db import tenant_tx
from vulnex.deps import client_ip, engine_of, require

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])

Reader = Annotated[Principal, Depends(require(Permission.REPORTS_READ))]
Creator = Annotated[Principal, Depends(require(Permission.REPORTS_CREATE))]

ReportType = Literal[
    "full_vulnerability",
    "executive_summary",
    "technical_vulnerability",
    "asset_specific",
    "compliance_assessment",
    "remediation_progress",
    "historical_comparison",
]
ExportFormat = Literal["json", "csv", "html", "pdf"]

REPORT_TYPE_LABELS: dict[ReportType, str] = {
    "full_vulnerability": "Full Vulnerability Assessment",
    "executive_summary": "Executive Security Summary",
    "technical_vulnerability": "Technical Vulnerability Report",
    "asset_specific": "Asset-Specific Assessment Report",
    "compliance_assessment": "Compliance & Configuration Assessment Report",
    "remediation_progress": "Remediation Progress Report",
    "historical_comparison": "Historical Scan Comparison Report",
}


class ReportIn(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    report_type: ReportType = "full_vulnerability"
    asset_id: uuid.UUID | None = None
    scan_id_a: uuid.UUID | None = None
    scan_id_b: uuid.UUID | None = None


class ReportOut(BaseModel):
    id: uuid.UUID
    title: str
    report_type: ReportType
    parameters: dict[str, Any]
    summary: dict[str, Any]
    created_at: datetime


class ReportDetailOut(ReportOut):
    payload: dict[str, Any]


def _csv_cell(value: object) -> str:
    """Escape spreadsheet formula prefixes (`=`, `+`, `-`, `@`) to prevent CSV injection."""
    s = "" if value is None else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def render_report_html(title: str, report_type: ReportType, payload: dict[str, Any]) -> str:
    """Render a self-contained, escaped HTML security assessment report."""
    esc = html.escape
    stats = payload.get("statistics", {})
    sev = stats.get("by_severity", {})
    findings = payload.get("findings", [])
    compliance = payload.get("compliance", [])
    engines = payload.get("engines", [])

    rows_html = []
    for f in findings[:250]:
        cves = ", ".join(f.get("cves") or []) or "—"
        rows_html.append(
            "<tr>"
            f"<td>{esc(str(f.get('severity', '')).upper())}</td>"
            f"<td>{esc(str(f.get('title', '')))}</td>"
            f"<td><code>{esc(str(f.get('asset_target', '')))}</code></td>"
            f"<td>{esc(str(f.get('source_engine', 'builtin')))}</td>"
            f"<td>{esc(cves)}</td>"
            f"<td>{esc(str(f.get('status', '')))}</td>"
            f"<td>{esc(str(f.get('remediation', ''))[:240])}</td>"
            "</tr>"
        )

    comp_html = []
    for c in compliance[:50]:
        comp_html.append(
            "<tr>"
            f"<td>{esc(str(c.get('benchmark_name', '')))}</td>"
            f"<td>{esc(str(c.get('framework', '')).upper())}</td>"
            f"<td><code>{esc(str(c.get('target_host', '')))}</code></td>"
            f"<td>{c.get('passed_count', 0)}</td>"
            f"<td>{c.get('failed_count', 0)}</td>"
            f"<td>{c.get('score_percent', '—')}%</td>"
            "</tr>"
        )

    engine_items = (
        "".join(
            f"<li><strong>{esc(str(e.get('name', '')))}</strong> "
            f"({esc(str(e.get('engine', '')))}) — "
            f"version: {esc(str(e.get('version') or 'unknown'))}, "
            f"status: {esc(str(e.get('health_status', '')))}</li>"
            for e in engines
        )
        or "<li>VULNEX Built-in Discovery &amp; Checks Engine</li>"
    )
    findings_tbody = (
        "".join(rows_html) or '<tr><td colspan="7">No findings recorded for this scope.</td></tr>'
    )
    comp_tbody = (
        "".join(comp_html) or '<tr><td colspan="6">No compliance assessments recorded.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{esc(title)} · VULNEX Report</title>
<style>
  body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    color: #0f172a; margin: 2rem; line-height: 1.5;
  }}
  h1, h2 {{ color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: .35rem; }}
  .meta {{ color: #475569; font-size: .9rem; margin-bottom: 1.5rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: .75rem; margin: 1rem 0; }}
  .card {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: .75rem; background: #f8fafc; }}
  .card .num {{ font-size: 1.5rem; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: .85rem; }}
  th, td {{ border: 1px solid #e2e8f0; padding: .45rem .6rem; text-align: left; }}
  th {{ background: #f1f5f9; }}
  .notice {{
    background: #fffbeb; border: 1px solid #fde68a;
    padding: .75rem; border-radius: 6px; font-size: .85rem;
  }}
</style>
</head>
<body>
  <h1>{esc(title)}</h1>
  <div class="meta">
    Report type: <strong>{esc(REPORT_TYPE_LABELS[report_type])}</strong> ·
    Organization: <strong>{esc(str(payload.get("organization", "")))}</strong> ·
    Generated: <strong>{esc(str(payload.get("generated_at", "")))}</strong> ·
    VULNEX v{esc(str(payload.get("platform_version", __version__)))}
  </div>

  <h2>1. Executive Summary</h2>
  <p>{esc(str(payload.get("executive_summary", "")))}</p>
  <div class="grid">
    <div class="card"><div>Critical</div><div class="num">{int(sev.get("critical", 0))}</div></div>
    <div class="card"><div>High</div><div class="num">{int(sev.get("high", 0))}</div></div>
    <div class="card"><div>Medium</div><div class="num">{int(sev.get("medium", 0))}</div></div>
    <div class="card"><div>Low</div><div class="num">{int(sev.get("low", 0))}</div></div>
    <div class="card"><div>Info</div><div class="num">{int(sev.get("info", 0))}</div></div>
  </div>

  <h2>2. Assessment Scope &amp; Methodology</h2>
  <p>{esc(str(payload.get("methodology", "")))}</p>
  <h3>Tools &amp; Engine Versions</h3>
  <ul>{engine_items}</ul>

  <h2>3. Vulnerability Findings ({len(findings)})</h2>
  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Title</th><th>Asset</th><th>Engine</th>
        <th>CVEs</th><th>Status</th><th>Remediation</th>
      </tr>
    </thead>
    <tbody>{findings_tbody}</tbody>
  </table>

  <h2>4. Compliance &amp; Configuration Assessments ({len(compliance)})</h2>
  <div class="notice">{esc(COMPLIANCE_DISCLAIMER)}</div>
  <table>
    <thead>
      <tr>
        <th>Benchmark</th><th>Framework</th><th>Host</th>
        <th>Passed</th><th>Failed</th><th>Score</th>
      </tr>
    </thead>
    <tbody>{comp_tbody}</tbody>
  </table>

  <h2>5. Limitations &amp; Appendix</h2>
  <p>{esc(str(payload.get("limitations", "")))}</p>
</body>
</html>"""


def render_report_csv(payload: dict[str, Any]) -> str:
    """Export findings from the report as a formula-safe CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "ID",
            "Title",
            "Severity",
            "CVSS",
            "Risk Score",
            "Asset",
            "Port",
            "Source Engine",
            "CVEs",
            "CWEs",
            "Status",
            "First Seen",
            "Last Seen",
            "Remediation",
        ]
    )
    for f in payload.get("findings", []):
        writer.writerow(
            [
                _csv_cell(f.get("id")),
                _csv_cell(f.get("title")),
                _csv_cell(f.get("severity")),
                _csv_cell(f.get("severity_score")),
                _csv_cell(f.get("risk_score")),
                _csv_cell(f.get("asset_target")),
                _csv_cell(f.get("port") or ""),
                _csv_cell(f.get("source_engine", "builtin")),
                _csv_cell(" ".join(f.get("cves") or [])),
                _csv_cell(" ".join(f.get("cwes") or [])),
                _csv_cell(f.get("status")),
                _csv_cell(f.get("first_seen_at")),
                _csv_cell(f.get("last_seen_at")),
                _csv_cell(f.get("remediation")),
            ]
        )
    return buf.getvalue()


def _pdf_escape(text_line: str) -> str:
    safe = text_line.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_report_pdf(title: str, report_type: ReportType, payload: dict[str, Any]) -> bytes:
    """Generate a standards-compliant PDF 1.4 document with zero native dependencies."""
    lines: list[str] = [
        f"VULNEX SECURITY REPORT: {title}",
        f"Type: {REPORT_TYPE_LABELS[report_type]}",
        f"Organization: {payload.get('organization', '')}",
        f"Generated: {payload.get('generated_at', '')}",
        "-" * 78,
        "EXECUTIVE SUMMARY",
        str(payload.get("executive_summary", "")),
        "",
    ]
    stats = payload.get("statistics", {})
    sev = stats.get("by_severity", {})
    lines.append(
        f"Totals: {stats.get('total_findings', 0)} findings | "
        f"Critical: {sev.get('critical', 0)} | High: {sev.get('high', 0)} | "
        f"Medium: {sev.get('medium', 0)} | Low: {sev.get('low', 0)} | Info: {sev.get('info', 0)}"
    )
    lines.append(f"Assets assessed: {stats.get('assets_total', 0)}")
    lines.append("")
    lines.append("DETAILED FINDINGS (Top 80)")
    lines.append("-" * 78)
    for idx, f in enumerate(payload.get("findings", [])[:80], start=1):
        cves = ",".join(f.get("cves") or [])
        lines.append(
            f"{idx}. [{str(f.get('severity', '')).upper()}] {str(f.get('title', ''))[:65]}"
        )
        asset_t = f.get("asset_target", "")
        eng_t = f.get("source_engine", "builtin")
        lines.append(
            f"   Asset: {asset_t} | Engine: {eng_t} | "
            f"Status: {f.get('status', '')} | CVEs: {cves or 'none'}"
        )
        if f.get("remediation"):
            lines.append(f"   Remediation: {str(f['remediation'])[:95]}")
    if payload.get("compliance"):
        lines.append("")
        lines.append("COMPLIANCE ASSESSMENTS")
        lines.append("-" * 78)
        for c in payload["compliance"][:25]:
            bname = c.get("benchmark_name", "")
            fw = c.get("framework", "")
            host = c.get("target_host", "")
            p_cnt = c.get("passed_count", 0)
            f_cnt = c.get("failed_count", 0)
            pct = c.get("score_percent", "N/A")
            lines.append(f"- {bname} ({fw}) on {host}: Pass {p_cnt}, Fail {f_cnt} ({pct}%)")
    lines.append("")
    lines.append("LIMITATIONS")
    lines.append(str(payload.get("limitations", "")))

    # Wrap long lines to 88 chars and paginate at 48 lines per page.
    wrapped: list[str] = []
    for raw in lines:
        if len(raw) <= 88:
            wrapped.append(raw)
        else:
            for i in range(0, len(raw), 88):
                wrapped.append(raw[i : i + 88])
    pages = [wrapped[i : i + 48] for i in range(0, len(wrapped), 48)] or [["Empty report"]]

    # Build minimal PDF 1.4 objects: 1=Catalog, 2=Pages, 3=Font, then (Page, Content) pairs.
    objects: list[bytes] = []
    page_ids: list[int] = []
    next_id = 4
    page_objs: list[tuple[int, int, bytes]] = []
    for p_lines in pages:
        content_cmds = ["BT", "/F1 9 Tf", "40 755 Td", "14 TL"]
        for line in p_lines:
            content_cmds.append(f"({_pdf_escape(line)}) Tj T*")
        content_cmds.append("ET")
        stream = "\n".join(content_cmds).encode("latin-1")
        page_id = next_id
        content_id = next_id + 1
        next_id += 2
        page_ids.append(page_id)
        page_objs.append((page_id, content_id, stream))

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append(
        f"2 0 obj << /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >> endobj\n".encode()
    )
    objects.append(b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n")
    for page_id, content_id, stream in page_objs:
        page_obj = (
            f"{page_id} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >> endobj\n"
        )
        objects.append(page_obj.encode())
        objects.append(
            f"{content_id} 0 obj << /Length {len(stream)} >> stream\n".encode()
            + stream
            + b"\nendstream endobj\n"
        )

    out = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    )
    return bytes(out)


@router.get("")
def list_reports(
    request: Request,
    principal: Reader,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> list[ReportOut]:
    with tenant_tx(engine_of(request), principal) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT id, title, report_type, parameters, summary, created_at "
                    "FROM app.report WHERE tenant_id = app.current_tenant() "
                    "ORDER BY created_at DESC LIMIT :limit"
                ),
                {"limit": limit},
            )
            .mappings()
            .all()
        )
    return [ReportOut(**r) for r in rows]


@router.post("", status_code=status.HTTP_201_CREATED)
def generate_report(
    body: ReportIn,
    request: Request,
    principal: Creator,
) -> ReportDetailOut:
    """Generate a real database-backed security assessment report."""
    now = datetime.now(UTC)
    title = (
        body.title or f"{REPORT_TYPE_LABELS[body.report_type]} ({now.strftime('%Y-%m-%d')})"
    ).strip()

    with tenant_tx(engine_of(request), principal) as conn:
        findings_rows = (
            conn.execute(
                text(
                    "SELECT f.id, f.title, f.severity, f.severity_score, f.risk_score, f.risk_band,"
                    "  f.confidence, f.status, f.cves, f.cwes, f.source_engine, f.port,"
                    "  f.affected_component, f.explanation, f.remediation, f.first_seen_at,"
                    "  f.last_seen_at, f.resolved_at, f.reopen_count, a.target AS asset_target "
                    "FROM app.finding f "
                    "JOIN app.asset a ON a.tenant_id = f.tenant_id AND a.id = f.asset_id "
                    "WHERE f.tenant_id = app.current_tenant() "
                    "AND (CAST(:aid AS uuid) IS NULL OR f.asset_id = CAST(:aid AS uuid)) "
                    "ORDER BY f.risk_score DESC, f.severity_score DESC LIMIT 500"
                ),
                {"aid": body.asset_id},
            )
            .mappings()
            .all()
        )
        assets_total = int(
            conn.execute(
                text(
                    "SELECT count(*) FROM app.asset "
                    "WHERE tenant_id = app.current_tenant() AND status = 'active'"
                )
            ).scalar_one()
        )
        engines_rows = (
            conn.execute(
                text(
                    "SELECT name, engine, health_status, detected_version AS version "
                    "FROM app.scanner_integration WHERE tenant_id = app.current_tenant() "
                    "ORDER BY engine, name"
                )
            )
            .mappings()
            .all()
        )
        comp_rows = (
            conn.execute(
                text(
                    "SELECT id, source_engine, framework, benchmark_name, target_host,"
                    "  passed_count, failed_count, not_applicable_count, unknown_count,"
                    "  score_percent, assessed_at "
                    "FROM app.compliance_assessment WHERE tenant_id = app.current_tenant() "
                    "AND (CAST(:aid AS uuid) IS NULL OR asset_id = CAST(:aid AS uuid)) "
                    "ORDER BY assessed_at DESC LIMIT 100"
                ),
                {"aid": body.asset_id},
            )
            .mappings()
            .all()
        )

        by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        by_status: dict[str, int] = {}
        by_engine: dict[str, int] = {}
        serialized_findings: list[dict[str, Any]] = []
        for r in findings_rows:
            sev = str(r["severity"])
            by_severity[sev] = by_severity.get(sev, 0) + 1
            st = str(r["status"])
            by_status[st] = by_status.get(st, 0) + 1
            eng = str(r["source_engine"])
            by_engine[eng] = by_engine.get(eng, 0) + 1
            serialized_findings.append(
                {
                    "id": str(r["id"]),
                    "title": r["title"],
                    "severity": sev,
                    "severity_score": float(r["severity_score"]),
                    "risk_score": int(r["risk_score"]),
                    "risk_band": r["risk_band"],
                    "confidence": r["confidence"],
                    "status": st,
                    "cves": list(r["cves"] or []),
                    "cwes": list(r["cwes"] or []),
                    "source_engine": eng,
                    "port": r["port"],
                    "affected_component": r["affected_component"],
                    "asset_target": r["asset_target"],
                    "explanation": r["explanation"],
                    "remediation": r["remediation"],
                    "first_seen_at": r["first_seen_at"].isoformat(),
                    "last_seen_at": r["last_seen_at"].isoformat(),
                    "resolved_at": r["resolved_at"].isoformat() if r["resolved_at"] else None,
                    "reopen_count": int(r["reopen_count"]),
                }
            )

        serialized_comp = [
            {
                "id": str(c["id"]),
                "source_engine": c["source_engine"],
                "framework": c["framework"],
                "benchmark_name": c["benchmark_name"],
                "target_host": c["target_host"],
                "passed_count": int(c["passed_count"]),
                "failed_count": int(c["failed_count"]),
                "not_applicable_count": int(c["not_applicable_count"]),
                "unknown_count": int(c["unknown_count"]),
                "score_percent": float(c["score_percent"])
                if c["score_percent"] is not None
                else None,
                "assessed_at": c["assessed_at"].isoformat(),
            }
            for c in comp_rows
        ]

        statistics = {
            "assets_total": assets_total,
            "total_findings": len(serialized_findings),
            "by_severity": by_severity,
            "by_status": by_status,
            "by_engine": by_engine,
            "compliance_assessments": len(serialized_comp),
        }
        exec_summary = (
            f"Assessed {assets_total} active authorized asset(s) for {principal.tenant_name}. "
            f"Recorded {len(serialized_findings)} finding(s): "
            f"{by_severity['critical']} critical, {by_severity['high']} high, "
            f"{by_severity['medium']} medium, {by_severity['low']} low, "
            f"{by_severity['info']} info. "
            f"Completed {len(serialized_comp)} compliance assessment(s)."
        )
        payload: dict[str, Any] = {
            "organization": principal.tenant_name,
            "platform_version": __version__,
            "generated_at": now.isoformat(),
            "report_type": body.report_type,
            "executive_summary": exec_summary,
            "methodology": (
                "Authorized non-intrusive assessment combining VULNEX discovery/intelligence "
                "with configured open-source engines "
                "(OpenVAS, Wazuh, OpenSCAP, Nuclei, DefectDojo)."
            ),
            "limitations": (
                "Findings reflect point-in-time observations within explicitly authorized scopes. "
                + COMPLIANCE_DISCLAIMER
            ),
            "statistics": statistics,
            "engines": [dict(e) for e in engines_rows],
            "findings": serialized_findings,
            "compliance": serialized_comp,
        }
        params = body.model_dump(mode="json", exclude_none=True)

        row = (
            conn.execute(
                text(
                    "INSERT INTO app.report ("
                    "  tenant_id, title, report_type, parameters, summary, payload, created_by"
                    ") VALUES ("
                    "  app.current_tenant(), :title, :rtype, :params, :summary, :payload, :by"
                    ") RETURNING id, title, report_type, parameters, summary, payload, created_at"
                ).bindparams(
                    bindparam("params", type_=JSONB),
                    bindparam("summary", type_=JSONB),
                    bindparam("payload", type_=JSONB),
                ),
                {
                    "title": title[:200],
                    "rtype": body.report_type,
                    "params": params,
                    "summary": statistics,
                    "payload": payload,
                    "by": principal.user_id,
                },
            )
            .mappings()
            .one()
        )
        audit.record(
            conn,
            principal,
            "report.generated",
            target_type="report",
            target_id=str(row["id"]),
            ip=client_ip(request),
            detail={"report_type": body.report_type, "findings": len(serialized_findings)},
        )
    return ReportDetailOut(**row)


@router.get("/{report_id}")
def get_report(
    report_id: uuid.UUID,
    request: Request,
    principal: Reader,
) -> ReportDetailOut:
    with tenant_tx(engine_of(request), principal) as conn:
        row = (
            conn.execute(
                text(
                    "SELECT id, title, report_type, parameters, summary, payload, created_at "
                    "FROM app.report WHERE tenant_id = app.current_tenant() AND id = :id"
                ),
                {"id": report_id},
            )
            .mappings()
            .first()
        )
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found")
    return ReportDetailOut(**row)


@router.get("/{report_id}/export")
def export_report(
    report_id: uuid.UUID,
    request: Request,
    principal: Reader,
    format: Annotated[ExportFormat, Query()] = "json",
) -> Response:
    """Export a generated report as JSON, CSV, HTML, or PDF."""
    with tenant_tx(engine_of(request), principal) as conn:
        row = (
            conn.execute(
                text(
                    "SELECT id, title, report_type, payload "
                    "FROM app.report WHERE tenant_id = app.current_tenant() AND id = :id"
                ),
                {"id": report_id},
            )
            .mappings()
            .first()
        )
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found")

    slug = f"vulnex-report-{str(report_id)[:8]}"
    payload = dict(row["payload"] or {})
    if format == "json":
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{slug}.json"'},
        )
    if format == "csv":
        return Response(
            content=render_report_csv(payload),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{slug}.csv"'},
        )
    if format == "html":
        return Response(
            content=render_report_html(row["title"], row["report_type"], payload),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{slug}.html"'},
        )
    pdf_bytes = render_report_pdf(row["title"], row["report_type"], payload)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{slug}.pdf"'},
    )
