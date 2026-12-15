"""Wazuh Manager REST API adapter for endpoint vulnerabilities & SCA compliance (Priority 2).

Reference: https://github.com/wazuh/wazuh
Connects to Wazuh Manager REST API v4.x using JWT authentication, retrieves agent inventory,
vulnerability detector findings, and Security Configuration Assessment (SCA) checks with
CIS / NIST SP 800-53 / PCI DSS / ISO 27001 compliance mappings.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any

import httpx

from vulnex.engines.base import (
    ComplianceFramework,
    ComplianceStatus,
    EngineConfig,
    EngineExecutionError,
    EngineHealth,
    EngineKind,
    EngineScanRequest,
    EngineScanResult,
    NormalizedComplianceAssessment,
    NormalizedComplianceControl,
    NormalizedFinding,
    ScannerEngineAdapter,
    default_cvss_for_severity,
    extract_cves,
    extract_cwes,
    severity_from_cvss,
    validate_authorized_targets,
    validate_endpoint_url,
)


def _map_wazuh_framework(
    policy_name: str, compliance_list: list[dict[str, Any]]
) -> ComplianceFramework:
    haystack = (
        policy_name.lower() + " " + " ".join(str(c.get("key", "")).lower() for c in compliance_list)
    )
    if "cis" in haystack:
        return "cis"
    if "nist_800_53" in haystack or "nist 800-53" in haystack:
        return "nist_800_53"
    if "nist_csf" in haystack or "nist csf" in haystack:
        return "nist_csf"
    if "pci_dss" in haystack or "pci dss" in haystack:
        return "pci_dss"
    if "iso_27001" in haystack or "iso 27001" in haystack or "tsc" in haystack:
        return "iso_27001"
    return "custom"


def _map_sca_status(result: str | None) -> ComplianceStatus:
    norm = (result or "").strip().lower()
    if norm in ("passed", "pass"):
        return "passed"
    if norm in ("failed", "fail"):
        return "failed"
    if norm in ("not applicable", "not_applicable", "n/a"):
        return "not_applicable"
    return "unknown"


def parse_wazuh_vulnerabilities(
    items: list[dict[str, Any]],
    *,
    agent_target: str,
    agent_id: str,
    agent_name: str,
) -> list[NormalizedFinding]:
    """Normalize Wazuh `/vulnerability/{agent_id}` items into VULNEX findings."""
    findings: list[NormalizedFinding] = []
    for item in items:
        cve = str(item.get("cve") or "").strip().upper()
        pkg_name = str(item.get("name") or item.get("package", {}).get("name") or "unknown")
        pkg_ver = str(item.get("version") or item.get("package", {}).get("version") or "")
        title = str(
            item.get("title") or f"{cve or 'Vulnerability'} in {pkg_name} {pkg_ver}"
        ).strip()
        sev_raw = str(item.get("severity") or "info")
        cvss3 = item.get("cvss3_score")
        cvss2 = item.get("cvss2_score")
        score: float | None = None
        cvss_version: str | None = None
        if cvss3 is not None:
            try:
                score = round(float(cvss3), 1)
                cvss_version = "3.1"
            except (TypeError, ValueError):
                pass
        elif cvss2 is not None:
            try:
                score = round(float(cvss2), 1)
                cvss_version = "2.0"
            except (TypeError, ValueError):
                pass

        severity = severity_from_cvss(score, fallback=sev_raw)
        final_score = score if score is not None else default_cvss_for_severity(severity)
        cves = extract_cves(cve, title)
        cwes = extract_cwes(str(item.get("cwe") or ""), title)
        refs: list[str] = []
        raw_refs = item.get("external_references") or item.get("references") or []
        if isinstance(raw_refs, list):
            refs = [str(r) for r in raw_refs if isinstance(r, str)][:20]

        component = f"{pkg_name} {pkg_ver}".strip()
        findings.append(
            NormalizedFinding(
                source_engine="wazuh",
                check_id=f"wazuh:{cve or pkg_name}:{pkg_name}",
                target=agent_target,
                title=title[:300],
                description=(str(item.get("condition") or item.get("rationale") or title)[:4000]),
                severity=severity,
                cvss_score=final_score,
                cvss_version=cvss_version,
                cves=cves,
                cwes=cwes,
                port=None,
                address=agent_target if _is_ipv4(agent_target) else None,
                affected_component=component[:250],
                category="vulnerability",
                confidence="confirmed" if item.get("status") == "VALID" else "probable",
                evidence={
                    "agent_id": agent_id,
                    "agent_name": agent_name,
                    "package": pkg_name,
                    "version": pkg_ver,
                    "architecture": item.get("architecture"),
                    "detection_time": item.get("detection_time"),
                },
                remediation=(
                    f"Upgrade package {pkg_name} (currently {pkg_ver}) to a patched vendor release."
                    if pkg_ver
                    else f"Update package {pkg_name} to a patched release."
                ),
                references=refs,
                raw_output=dict(item),
            )
        )
    return findings


def parse_wazuh_sca_assessment(
    policy: dict[str, Any],
    checks: list[dict[str, Any]],
    *,
    agent_target: str,
    engine_version: str | None = None,
) -> NormalizedComplianceAssessment:
    """Normalize a Wazuh SCA policy + checks into a VULNEX compliance assessment."""
    policy_name = str(policy.get("name") or policy.get("policy_id") or "Wazuh SCA Policy")
    controls: list[NormalizedComplianceControl] = []
    all_compliance: list[dict[str, Any]] = []

    for chk in checks:
        comp_items = chk.get("compliance") or []
        if isinstance(comp_items, list):
            all_compliance.extend(c for c in comp_items if isinstance(c, dict))
        frameworks = sorted(
            {
                f"{c.get('key', '')}:{c.get('value', '')}".strip(":")
                for c in comp_items
                if isinstance(c, dict) and c.get("key")
            }
        )
        ctrl_id = str(chk.get("id") or chk.get("title") or "unknown")
        status = _map_sca_status(chk.get("result"))
        controls.append(
            NormalizedComplianceControl(
                control_id=ctrl_id[:200],
                title=str(chk.get("title") or ctrl_id)[:400],
                status=status,
                severity="high" if status == "failed" else "medium",
                category="configuration",
                description=str(chk.get("description") or chk.get("rationale") or "")[:4000],
                evidence={
                    "condition": chk.get("condition"),
                    "reason": chk.get("reason"),
                    "file": chk.get("file"),
                    "command": chk.get("command"),
                },
                remediation=str(chk.get("remediation") or "")[:4000],
                frameworks=frameworks,
                references=[str(chk["references"])] if chk.get("references") else [],
            )
        )

    framework = _map_wazuh_framework(policy_name, all_compliance)
    return NormalizedComplianceAssessment(
        source_engine="wazuh",
        framework=framework,
        benchmark_name=policy_name[:300],
        benchmark_version=str(policy.get("hash_file") or "")[:100] or None,
        profile_name=str(policy.get("policy_id") or "")[:200] or None,
        target_host=agent_target,
        controls=controls,
        engine_version=engine_version,
        raw_summary={
            "policy_id": policy.get("policy_id"),
            "pass": policy.get("pass"),
            "fail": policy.get("fail"),
            "invalid": policy.get("invalid"),
            "score": policy.get("score"),
        },
    )


def _is_ipv4(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


class WazuhAdapter(ScannerEngineAdapter):
    """Wazuh Manager REST API v4.x adapter."""

    engine_kind: EngineKind = "wazuh"

    def __init__(self, config: EngineConfig, *, http_client: httpx.Client | None = None) -> None:
        super().__init__(config)
        self._http = http_client

    def _client(self) -> tuple[httpx.Client, bool]:
        if self._http is not None:
            return self._http, False
        base_url = validate_endpoint_url(self.config.endpoint_url)
        timeout = min(self.config.timeout_seconds, 60)
        return httpx.Client(base_url=base_url, verify=self.config.verify_tls, timeout=timeout), True

    def _authenticate(self, client: httpx.Client) -> str:
        username = str(self.config.credentials.get("username") or "")
        password = str(self.config.credentials.get("password") or "")
        if not username or not password:
            raise EngineExecutionError("Wazuh API credentials (username and password) are required")
        resp = client.post("/security/user/authenticate", auth=(username, password))
        resp.raise_for_status()
        data = resp.json()
        token = data.get("data", {}).get("token")
        if not token:
            raise EngineExecutionError("Wazuh authentication response did not contain a JWT token")
        return str(token)

    def check_health(self) -> EngineHealth:
        started = time.perf_counter()
        client, should_close = self._client()
        try:
            validate_endpoint_url(self.config.endpoint_url)
            token = self._authenticate(client)
            resp = client.get("/", headers={"Authorization": f"Bearer {token}"})
            resp.raise_for_status()
            info = resp.json().get("data", {})
            version = str(info.get("api_version") or info.get("title") or "Wazuh API")
            return EngineHealth(
                status="healthy",
                version=version,
                latency_ms=round((time.perf_counter() - started) * 1000, 1),
                message="Authenticated with Wazuh Manager API",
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
        started_at = datetime.now(UTC)
        targets = validate_authorized_targets(request.targets, request.scope_entries)
        target_set = {t.lower() for t in targets}
        client, should_close = self._client()
        try:
            token = self._authenticate(client)
            headers = {"Authorization": f"Bearer {token}"}
            info = client.get("/", headers=headers).json().get("data", {})
            engine_version = str(info.get("api_version") or "Wazuh")

            agents_resp = client.get("/agents", headers=headers, params={"limit": 500})
            agents_resp.raise_for_status()
            agents = agents_resp.json().get("data", {}).get("affected_items", [])

            matched_agents: list[tuple[dict[str, Any], str]] = []
            for ag in agents:
                ag_ip = str(ag.get("ip") or "").strip().lower()
                ag_name = str(ag.get("name") or "").strip().lower()
                if ag_ip in target_set:
                    matched_agents.append((ag, ag_ip))
                elif ag_name in target_set:
                    matched_agents.append((ag, ag_name))

            all_findings: list[NormalizedFinding] = []
            all_assessments: list[NormalizedComplianceAssessment] = []
            include_sca = bool(request.options.get("include_sca", True))

            for ag, matched_target in matched_agents:
                ag_id = str(ag.get("id") or "")
                ag_name = str(ag.get("name") or matched_target)
                if not ag_id:
                    continue

                # 1. Endpoint vulnerabilities
                v_resp = client.get(
                    f"/vulnerability/{ag_id}", headers=headers, params={"limit": 500}
                )
                if v_resp.is_success:
                    v_items = v_resp.json().get("data", {}).get("affected_items", [])
                    all_findings.extend(
                        parse_wazuh_vulnerabilities(
                            v_items,
                            agent_target=matched_target,
                            agent_id=ag_id,
                            agent_name=ag_name,
                        )
                    )

                # 2. Security Configuration Assessment (SCA)
                if include_sca:
                    sca_resp = client.get(f"/sca/{ag_id}", headers=headers)
                    if sca_resp.is_success:
                        policies = sca_resp.json().get("data", {}).get("affected_items", [])
                        for pol in policies:
                            pol_id = str(pol.get("policy_id") or "")
                            if not pol_id:
                                continue
                            chk_resp = client.get(
                                f"/sca/{ag_id}/checks/{pol_id}",
                                headers=headers,
                                params={"limit": 500},
                            )
                            checks_items = (
                                chk_resp.json().get("data", {}).get("affected_items", [])
                                if chk_resp.is_success
                                else []
                            )
                            all_assessments.append(
                                parse_wazuh_sca_assessment(
                                    pol,
                                    checks_items,
                                    agent_target=matched_target,
                                    engine_version=engine_version,
                                )
                            )

            return EngineScanResult(
                engine="wazuh",
                status="completed",
                engine_version=engine_version,
                findings=all_findings,
                compliance_assessments=all_assessments,
                raw_summary={
                    "agents_total": len(agents),
                    "agents_matched": len(matched_agents),
                    "findings_count": len(all_findings),
                    "compliance_assessments_count": len(all_assessments),
                },
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineScanResult(
                engine="wazuh",
                status="failed",
                error=str(exc)[:1000],
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
        finally:
            if should_close:
                client.close()
