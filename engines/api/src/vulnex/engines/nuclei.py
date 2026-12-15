"""ProjectDiscovery Nuclei template-based vulnerability scanner adapter (Priority 4).

Reference: https://github.com/projectdiscovery/nuclei
Executes `nuclei` via strict argument lists (never shell interpolation), enforces safe default
tags (excluding dos/fuzz/intrusive templates), validates target scope prior to launch, and
normalizes Nuclei JSONL output into VULNEX findings.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from vulnex.engines.base import (
    EngineConfigError,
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
)

# Never run destructive, DoS, or fuzzing templates by default.
FORBIDDEN_NUCLEI_TAGS = frozenset({"dos", "fuzz", "fuzzing", "intrusive", "bruteforce"})
DEFAULT_SAFE_TAGS = ("cve", "misconfig", "exposure", "ssl", "http-headers", "tech")
_SAFE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,48}$")
_VERSION_RE = re.compile(r"Nuclei Engine Version:\s*v?([0-9][^\s]*)", re.IGNORECASE)


def validate_nuclei_tags(tags: list[str] | None) -> list[str]:
    """Validate requested Nuclei tags and reject destructive/forbidden tags."""
    if not tags:
        return list(DEFAULT_SAFE_TAGS)
    cleaned: list[str] = []
    for t in tags:
        norm = t.strip().lower()
        if not norm:
            continue
        if not _SAFE_TAG_RE.fullmatch(norm):
            raise EngineConfigError(f"Invalid Nuclei template tag: {t!r}")
        if norm in FORBIDDEN_NUCLEI_TAGS:
            raise EngineConfigError(
                f"Nuclei tag {norm!r} is disallowed by VULNEX safe-scanning policy"
            )
        cleaned.append(norm)
    return cleaned or list(DEFAULT_SAFE_TAGS)


def _extract_host_and_port(record: dict[str, Any]) -> tuple[str, int | None]:
    host_raw = str(record.get("host") or record.get("matched-at") or "").strip()
    ip_raw = str(record.get("ip") or "").strip()
    port_val: int | None = None
    if record.get("port") is not None:
        try:
            p = int(record["port"])
            if 1 <= p <= 65535:
                port_val = p
        except (TypeError, ValueError):
            pass

    if "://" in host_raw:
        parsed = urlparse(host_raw)
        hostname = parsed.hostname or ip_raw or host_raw
        if port_val is None:
            if parsed.port:
                port_val = parsed.port
            elif parsed.scheme == "https":
                port_val = 443
            elif parsed.scheme == "http":
                port_val = 80
        return hostname, port_val

    if ":" in host_raw and host_raw.count(":") == 1:
        h, p_str = host_raw.split(":", 1)
        if p_str.isdigit() and port_val is None:
            port_val = int(p_str)
        return h or ip_raw, port_val

    return host_raw or ip_raw, port_val


def parse_nuclei_jsonl(
    jsonl_text: str,
    *,
    allowed_targets: set[str] | None = None,
) -> list[NormalizedFinding]:
    """Parse Nuclei `-jsonl` output lines into normalized VULNEX findings."""
    findings: list[NormalizedFinding] = []
    for raw_line in jsonl_text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue

        raw_info = rec.get("info")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        raw_cls = info.get("classification")
        classification: dict[str, Any] = raw_cls if isinstance(raw_cls, dict) else {}
        template_id = str(rec.get("template-id") or rec.get("templateID") or "unknown").strip()
        host, port = _extract_host_and_port(rec)
        ip = str(rec.get("ip") or "").strip() or None

        target = host
        if allowed_targets is not None:
            if host in allowed_targets:
                target = host
            elif ip and ip in allowed_targets:
                target = ip
            else:
                continue
        if not target:
            continue

        title = str(info.get("name") or template_id).strip()
        description = str(
            info.get("description") or f"Nuclei template {template_id} matched."
        ).strip()
        remediation = str(info.get("remediation") or "").strip()

        cvss_raw = classification.get("cvss-score")
        cvss_score: float | None = None
        if cvss_raw is not None:
            try:
                val = float(cvss_raw)
                if 0.0 <= val <= 10.0:
                    cvss_score = round(val, 1)
            except (TypeError, ValueError):
                pass
        sev_raw = str(info.get("severity") or "info")
        severity = severity_from_cvss(cvss_score, fallback=sev_raw)
        score = cvss_score if cvss_score is not None else default_cvss_for_severity(severity)

        raw_cve = classification.get("cve-id")
        raw_cwe = classification.get("cwe-id")
        cve_blobs = [template_id, title, description]
        cwe_blobs = [description]
        if isinstance(raw_cve, list):
            cve_blobs.extend(str(x) for x in raw_cve)
        elif raw_cve:
            cve_blobs.append(str(raw_cve))
        if isinstance(raw_cwe, list):
            cwe_blobs.extend(str(x) for x in raw_cwe)
        elif raw_cwe:
            cwe_blobs.append(str(raw_cwe))

        cves = extract_cves(*cve_blobs)
        cwes = extract_cwes(*cwe_blobs)

        refs_raw = info.get("reference") or []
        if isinstance(refs_raw, str):
            refs = [refs_raw]
        elif isinstance(refs_raw, list):
            refs = [str(r) for r in refs_raw if isinstance(r, str)][:20]
        else:
            refs = []

        tags = info.get("tags") or []
        tag_str = ",".join(tags) if isinstance(tags, list) else str(tags)
        category: Any = "vulnerability"
        if "misconfig" in tag_str:
            category = "misconfiguration"
        elif "exposure" in tag_str or severity == "info":
            category = "exposure"

        findings.append(
            NormalizedFinding(
                source_engine="nuclei",
                check_id=f"nuclei:{template_id}",
                target=target,
                title=title[:300],
                description=description[:4000],
                severity=severity,
                cvss_score=score,
                cvss_version="3.1" if classification.get("cvss-metrics") else None,
                cves=cves,
                cwes=cwes,
                port=port,
                address=ip,
                affected_component=str(rec.get("matched-at") or host)[:250],
                category=category,
                confidence="confirmed" if rec.get("matcher-status", True) else "probable",
                evidence={
                    "template_id": template_id,
                    "matched_at": rec.get("matched-at"),
                    "matcher_name": rec.get("matcher-name"),
                    "extracted_results": rec.get("extracted-results"),
                    "type": rec.get("type"),
                },
                remediation=remediation[:4000],
                references=refs,
                raw_output={
                    "template_id": template_id,
                    "host": host,
                    "matched_at": rec.get("matched-at"),
                    "severity": sev_raw,
                },
            )
        )
    return findings


class NucleiAdapter(ScannerEngineAdapter):
    """ProjectDiscovery Nuclei template-based vulnerability scanner adapter."""

    engine_kind: EngineKind = "nuclei"

    def _binary(self) -> str:
        configured = str(self.config.config.get("binary_path") or "").strip()
        if configured:
            p = Path(configured)
            if ".." in p.parts:
                raise EngineConfigError("Nuclei binary path must not contain '..'")
            if p.exists():
                return str(p)
            raise EngineExecutionError(f"Configured nuclei binary not found: {p}")
        found = shutil.which("nuclei")
        if not found:
            raise EngineExecutionError(
                "Nuclei CLI (`nuclei`) is not installed on this host. "
                "Install from https://github.com/projectdiscovery/nuclei "
                "or use the Nuclei worker container."
            )
        return found

    def check_health(self) -> EngineHealth:
        started = time.perf_counter()
        try:
            binary = self._binary()
            proc = subprocess.run(  # noqa: S603  # fixed argv list, shell=False
                [binary, "-version", "-silent", "-no-color"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            latency = round((time.perf_counter() - started) * 1000, 1)
            output = (proc.stdout or proc.stderr or "").strip()
            m = _VERSION_RE.search(output)
            version = (
                f"nuclei {m.group(1)}"
                if m
                else (output.splitlines()[0][:80] if output else "nuclei")
            )
            if proc.returncode == 0:
                return EngineHealth(
                    status="healthy",
                    version=version,
                    latency_ms=latency,
                    message="Nuclei CLI is installed and ready",
                )
            return EngineHealth(
                status="degraded",
                version=version,
                latency_ms=latency,
                message=f"nuclei -version exited with code {proc.returncode}",
            )
        except Exception as exc:  # noqa: BLE001
            return EngineHealth(
                status="unreachable",
                latency_ms=round((time.perf_counter() - started) * 1000, 1),
                message=str(exc)[:500],
            )

    def run_scan(self, request: EngineScanRequest) -> EngineScanResult:
        started_at = datetime.now(UTC)
        targets = validate_authorized_targets(request.targets, request.scope_entries)
        tags = validate_nuclei_tags(request.options.get("tags"))
        rate_limit = max(
            1, min(int(request.options.get("rate_limit", self.config.rate_limit_rpm)), 150)
        )
        severities = (
            "critical,high,medium"
            if request.intensity == "safe"
            else "critical,high,medium,low,info"
        )

        try:
            binary = self._binary()
            health = self.check_health()
            with tempfile.TemporaryDirectory(prefix="vulnex-nuclei-") as tmpdir:
                targets_file = Path(tmpdir) / "targets.txt"
                targets_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
                cmd = [
                    binary,
                    "-l",
                    str(targets_file),
                    "-jsonl",
                    "-silent",
                    "-no-color",
                    "-rate-limit",
                    str(rate_limit),
                    "-severity",
                    severities,
                    "-tags",
                    ",".join(tags),
                    "-exclude-tags",
                    ",".join(sorted(FORBIDDEN_NUCLEI_TAGS)),
                    "-timeout",
                    "10",
                    "-retries",
                    "1",
                ]
                templates_dir = str(self.config.config.get("templates_dir") or "").strip()
                if templates_dir:
                    tp = Path(templates_dir)
                    if ".." in tp.parts:
                        raise EngineConfigError("Nuclei templates_dir must not contain '..'")
                    if tp.exists():
                        cmd.extend(["-t", str(tp)])

                proc = subprocess.run(  # noqa: S603  # validated argv list, shell=False
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=min(request.timeout_seconds, self.config.timeout_seconds),
                    check=False,
                )
                if proc.returncode not in (0, 1):
                    raise EngineExecutionError(
                        f"nuclei exited with code {proc.returncode}: {(proc.stderr or '')[:400]}"
                    )
                findings = parse_nuclei_jsonl(proc.stdout, allowed_targets=set(targets))

            return EngineScanResult(
                engine="nuclei",
                status="completed",
                engine_version=health.version,
                findings=findings,
                raw_summary={
                    "targets_count": len(targets),
                    "tags": tags,
                    "rate_limit": rate_limit,
                    "findings_count": len(findings),
                },
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineScanResult(
                engine="nuclei",
                status="failed",
                error=str(exc)[:1000],
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
