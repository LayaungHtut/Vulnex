"""DefectDojo REST API v2 adapter for centralized vulnerability management (Priority 5).

Reference: https://github.com/DefectDojo/django-DefectDojo and https://docs.defectdojo.com/
Supports health/version checks, pulling & normalizing findings from DefectDojo engagements,
and pushing normalized VULNEX findings to DefectDojo for centralized deduplication and reporting.
"""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from vulnex.engines.base import (
    EngineConfig,
    EngineExecutionError,
    EngineHealth,
    EngineKind,
    EngineScanRequest,
    EngineScanResult,
    NormalizedFinding,
    ScannerEngineAdapter,
    default_cvss_for_severity,
    extract_cves,
    extract_cwes,
    severity_from_cvss,
    validate_authorized_targets,
    validate_endpoint_url,
)


def parse_defectdojo_findings(
    items: list[dict[str, Any]],
    *,
    allowed_targets: set[str] | None = None,
) -> list[NormalizedFinding]:
    """Normalize DefectDojo `/api/v2/findings/` records into VULNEX findings."""
    findings: list[NormalizedFinding] = []
    for item in items:
        if item.get("is_mitigated") or item.get("false_p") or item.get("duplicate"):
            continue
        fid = str(item.get("id") or "unknown")
        title = str(item.get("title") or f"DefectDojo Finding #{fid}").strip()
        description = str(item.get("description") or title).strip()
        remediation = str(item.get("mitigation") or "").strip()

        # Target resolution: file_path / component_name / endpoints
        target = ""
        endpoints = item.get("endpoints") or []
        if isinstance(endpoints, list) and endpoints:
            first_ep = endpoints[0]
            if isinstance(first_ep, dict):
                target = str(first_ep.get("host") or "")
            elif isinstance(first_ep, str):
                target = first_ep
        if not target:
            target = str(item.get("component_name") or item.get("file_path") or "").strip()
        if allowed_targets is not None and target not in allowed_targets:
            # If a single target was requested for this engagement sync, attach to it.
            if len(allowed_targets) == 1:
                target = next(iter(allowed_targets))
            else:
                continue
        if not target:
            target = "defectdojo-imported"

        cvss_raw = item.get("cvssv3_score")
        score: float | None = None
        if cvss_raw is not None:
            try:
                val = float(cvss_raw)
                if 0.0 <= val <= 10.0:
                    score = round(val, 1)
            except (TypeError, ValueError):
                pass
        sev_raw = str(item.get("severity") or "Info")
        severity = severity_from_cvss(score, fallback=sev_raw)
        final_score = score if score is not None else default_cvss_for_severity(severity)

        cve_blobs = [str(item.get("cve") or ""), title, description]
        vulns = item.get("vulnerability_ids") or []
        if isinstance(vulns, list):
            for v in vulns:
                if isinstance(v, dict) and v.get("vulnerability_id"):
                    cve_blobs.append(str(v["vulnerability_id"]))
        cves = extract_cves(*cve_blobs)
        cwe_val = item.get("cwe")
        cwes = (
            [f"CWE-{cwe_val}"]
            if isinstance(cwe_val, int) and cwe_val > 0
            else extract_cwes(description)
        )

        refs_raw = str(item.get("references") or "")
        refs = [
            r.strip()
            for r in refs_raw.splitlines()
            if r.strip().startswith(("http://", "https://"))
        ][:20]

        findings.append(
            NormalizedFinding(
                source_engine="defectdojo",
                check_id=f"defectdojo:{fid}",
                target=target,
                title=title[:300],
                description=description[:4000],
                severity=severity,
                cvss_score=final_score,
                cvss_version="3.1" if item.get("cvssv3") else None,
                cves=cves,
                cwes=cwes,
                port=None,
                address=None,
                affected_component=str(item.get("component_name") or item.get("file_path") or "")[
                    :250
                ]
                or None,
                category="vulnerability",
                confidence="confirmed" if item.get("verified") else "probable",
                evidence={
                    "defectdojo_id": item.get("id"),
                    "test_id": item.get("test"),
                    "numerical_severity": item.get("numerical_severity"),
                    "verified": item.get("verified"),
                },
                remediation=remediation[:4000],
                references=refs,
                raw_output={
                    "id": item.get("id"),
                    "severity": sev_raw,
                    "active": item.get("active"),
                    "verified": item.get("verified"),
                },
            )
        )
    return findings


class DefectDojoAdapter(ScannerEngineAdapter):
    """DefectDojo REST API v2 adapter."""

    engine_kind: EngineKind = "defectdojo"

    def __init__(self, config: EngineConfig, *, http_client: httpx.Client | None = None) -> None:
        super().__init__(config)
        self._http = http_client

    def _client(self) -> tuple[httpx.Client, bool]:
        if self._http is not None:
            return self._http, False
        base_url = validate_endpoint_url(self.config.endpoint_url)
        timeout = min(self.config.timeout_seconds, 60)
        return httpx.Client(base_url=base_url, verify=self.config.verify_tls, timeout=timeout), True

    def _headers(self) -> dict[str, str]:
        api_key = str(self.config.credentials.get("api_key") or "").strip()
        if not api_key:
            raise EngineExecutionError("DefectDojo API key (`api_key`) is required")
        return {"Authorization": f"Token {api_key}", "Accept": "application/json"}

    def check_health(self) -> EngineHealth:
        started = time.perf_counter()
        client, should_close = self._client()
        try:
            validate_endpoint_url(self.config.endpoint_url)
            resp = client.get("/api/v2/system_settings/", headers=self._headers())
            resp.raise_for_status()
            data = resp.json()
            results = data.get("results", []) if isinstance(data, dict) else []
            version = "DefectDojo API v2"
            if results and isinstance(results[0], dict) and results[0].get("time_zone"):
                version = f"DefectDojo API v2 ({results[0]['time_zone']})"
            return EngineHealth(
                status="healthy",
                version=version,
                latency_ms=round((time.perf_counter() - started) * 1000, 1),
                message="Connected to DefectDojo REST API v2",
            )
        except Exception as exc:  # noqa: BLE001
            return EngineHealth(
                status="unreachable",
                latency_ms=round((time.perf_counter() - started) * 1000, 1),
                message=str(exc)[:500],
            )
        finally:
            if should_close:
                client.close()

    def run_scan(self, request: EngineScanRequest) -> EngineScanResult:
        """Pull active findings from DefectDojo for authorized targets."""
        started_at = datetime.now(UTC)
        targets = validate_authorized_targets(request.targets, request.scope_entries)
        client, should_close = self._client()
        try:
            params: dict[str, Any] = {"active": "true", "duplicate": "false", "limit": 200}
            engagement_id = request.options.get("engagement_id") or self.config.config.get(
                "engagement_id"
            )
            if engagement_id:
                params["test__engagement"] = int(engagement_id)
            resp = client.get("/api/v2/findings/", headers=self._headers(), params=params)
            resp.raise_for_status()
            data = resp.json()
            items = data.get("results", []) if isinstance(data, dict) else []
            findings = parse_defectdojo_findings(items, allowed_targets=set(targets))
            return EngineScanResult(
                engine="defectdojo",
                status="completed",
                engine_version="DefectDojo API v2",
                findings=findings,
                raw_summary={
                    "total_remote_findings": len(items),
                    "imported_findings": len(findings),
                    "engagement_id": engagement_id,
                },
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineScanResult(
                engine="defectdojo",
                status="failed",
                error=str(exc)[:1000],
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
        finally:
            if should_close:
                client.close()

    def push_findings(
        self,
        findings: list[dict[str, Any]],
        *,
        engagement_id: int | None = None,
    ) -> dict[str, Any]:
        """Export normalized VULNEX findings into DefectDojo via Generic Findings Import."""
        eng = engagement_id or self.config.config.get("engagement_id")
        if not eng:
            raise EngineExecutionError("DefectDojo `engagement_id` is required to push findings")
        generic_payload = {
            "findings": [
                {
                    "title": f["title"],
                    "description": f.get("explanation") or f.get("description") or f["title"],
                    "severity": str(f.get("severity", "info")).capitalize(),
                    "mitigation": f.get("remediation") or "",
                    "cve": (f.get("cves") or [None])[0],
                    "active": f.get("status")
                    not in ("resolved", "false_positive", "closed_unverified"),
                    "verified": f.get("confidence") == "confirmed",
                    "unique_id_from_tool": f.get("dedupe_key") or str(f.get("id")),
                }
                for f in findings
            ]
        }
        client, should_close = self._client()
        try:
            resp = client.post(
                "/api/v2/import-scan/",
                headers=self._headers(),
                data={
                    "engagement": str(int(eng)),
                    "scan_type": "Generic Findings Import",
                    "active": "true",
                    "verified": "false",
                    "deduplication_on_engagement": "true",
                },
                files={
                    "file": (
                        "vulnex-findings.json",
                        json.dumps(generic_payload).encode("utf-8"),
                        "application/json",
                    )
                },
            )
            resp.raise_for_status()
            return dict(resp.json())
        except httpx.HTTPError as exc:
            raise EngineExecutionError(f"Failed to push findings to DefectDojo: {exc}") from exc
        finally:
            if should_close:
                client.close()
