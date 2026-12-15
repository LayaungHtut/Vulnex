"""OpenSCAP configuration & compliance assessment adapter (Priority 3).

Reference: https://github.com/OpenSCAP/openscap
Executes `oscap xccdf eval` via strict argument lists (never shell interpolation) and parses
OpenSCAP ARF / XCCDF XML reports with CIS, NIST SP 800-53, NIST CSF, PCI DSS, and ISO 27001
control mappings.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from vulnex.engines.base import (
    ComplianceFramework,
    ComplianceStatus,
    EngineConfigError,
    EngineExecutionError,
    EngineHealth,
    EngineKind,
    EngineScanRequest,
    EngineScanResult,
    NormalizedComplianceAssessment,
    NormalizedComplianceControl,
    ScannerEngineAdapter,
    SeverityLevel,
    validate_authorized_targets,
)

_DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)
_SAFE_PROFILE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
_VERSION_RE = re.compile(r"OpenSCAP command line tool \(oscap\)\s+([0-9][^\s]*)", re.IGNORECASE)


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _map_xccdf_result(raw: str | None) -> ComplianceStatus:
    norm = (raw or "").strip().lower()
    if norm in ("pass", "fixed"):
        return "passed"
    if norm in ("fail",):
        return "failed"
    if norm in ("notapplicable", "notselected", "notchecked"):
        return "not_applicable"
    return "unknown"


def _map_xccdf_severity(raw: str | None) -> SeverityLevel:
    norm = (raw or "").strip().lower()
    if norm == "high":
        return "high"
    if norm == "medium":
        return "medium"
    if norm == "low":
        return "low"
    if norm == "critical":
        return "critical"
    return "info"


def _detect_framework(text_blob: str) -> ComplianceFramework:
    low = text_blob.lower()
    if "cis" in low:
        return "cis"
    if "800-53" in low or "800_53" in low or "nist-800-53" in low:
        return "nist_800_53"
    if "csf" in low and "nist" in low:
        return "nist_csf"
    if "pci-dss" in low or "pci_dss" in low or "pci dss" in low:
        return "pci_dss"
    if "iso27001" in low or "iso-27001" in low or "iso_27001" in low or "27001" in low:
        return "iso_27001"
    return "custom"


def _extract_frameworks_from_idents(idents: list[str]) -> list[str]:
    mapped: set[str] = set()
    for ident in idents:
        low = ident.lower()
        if "cis" in low:
            mapped.add(f"CIS:{ident}")
        elif "800-53" in low or "nist" in low:
            mapped.add(f"NIST-800-53:{ident}")
        elif "pci" in low:
            mapped.add(f"PCI-DSS:{ident}")
        elif "iso" in low or "27001" in low:
            mapped.add(f"ISO-27001:{ident}")
        elif ident:
            mapped.add(ident)
    return sorted(mapped)[:20]


def parse_openscap_arf_xml(
    xml_text: str,
    *,
    target_host: str = "localhost",
    engine_version: str | None = None,
) -> NormalizedComplianceAssessment:
    """Parse an OpenSCAP ARF or XCCDF XML report into a NormalizedComplianceAssessment."""
    if _DTD_RE.search(xml_text[:4096]):
        raise EngineExecutionError("OpenSCAP XML contains disallowed DOCTYPE/ENTITY declaration")
    try:
        root = ET.fromstring(xml_text)  # noqa: S314  # DTD/ENTITY rejected above
    except ET.ParseError as exc:
        raise EngineExecutionError(f"Malformed OpenSCAP ARF/XCCDF XML: {exc}") from exc

    # Index Benchmark Rule metadata by id.
    rules_by_id: dict[str, dict[str, Any]] = {}
    benchmark_name = "OpenSCAP Benchmark"
    benchmark_version: str | None = None
    profile_name: str | None = None
    detected_target = target_host

    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "Benchmark":
            for child in elem:
                ctag = _strip_ns(child.tag)
                if ctag == "title" and child.text:
                    benchmark_name = child.text.strip()
                elif ctag == "version" and child.text:
                    benchmark_version = child.text.strip()
        elif tag == "Rule":
            rid = elem.attrib.get("id", "").strip()
            if not rid:
                continue
            r_title = ""
            r_desc = ""
            r_fix = ""
            r_idents: list[str] = []
            r_refs: list[str] = []
            for child in elem:
                ctag = _strip_ns(child.tag)
                txt = "".join(child.itertext()).strip()
                if ctag == "title" and txt:
                    r_title = txt
                elif ctag == "description" and txt:
                    r_desc = txt
                elif ctag == "fixtext" and txt:
                    r_fix = txt
                elif ctag == "ident" and txt:
                    r_idents.append(txt)
                elif ctag == "reference":
                    href = child.attrib.get("href", "").strip()
                    if href:
                        r_refs.append(href)
                    elif txt:
                        r_refs.append(txt)
            rules_by_id[rid] = {
                "title": r_title or rid,
                "description": r_desc,
                "remediation": r_fix,
                "severity": _map_xccdf_severity(elem.attrib.get("severity")),
                "idents": r_idents,
                "references": r_refs,
            }

    controls: list[NormalizedComplianceControl] = []
    framework_hints: list[str] = [benchmark_name]

    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "TestResult":
            for child in elem:
                ctag = _strip_ns(child.tag)
                if ctag == "profile":
                    profile_name = child.attrib.get("idref") or profile_name
                    if profile_name:
                        framework_hints.append(profile_name)
                elif ctag == "target" and child.text and child.text.strip():
                    detected_target = child.text.strip()
                elif ctag == "rule-result":
                    rid = child.attrib.get("idref", "").strip()
                    if not rid:
                        continue
                    res_text = ""
                    msg_texts: list[str] = []
                    rr_idents: list[str] = []
                    for sub in child:
                        stag = _strip_ns(sub.tag)
                        if stag == "result" and sub.text:
                            res_text = sub.text.strip()
                        elif stag == "message" and sub.text:
                            msg_texts.append(sub.text.strip())
                        elif stag == "ident" and sub.text:
                            rr_idents.append(sub.text.strip())
                    meta = rules_by_id.get(rid, {})
                    idents = list(meta.get("idents", [])) + rr_idents
                    framework_hints.extend(idents)
                    controls.append(
                        NormalizedComplianceControl(
                            control_id=rid[:200],
                            title=str(meta.get("title") or rid)[:400],
                            status=_map_xccdf_result(res_text),
                            severity=meta.get("severity")
                            or _map_xccdf_severity(child.attrib.get("severity")),
                            category="configuration",
                            description=str(meta.get("description") or "")[:4000],
                            evidence={
                                "raw_result": res_text,
                                "messages": msg_texts[:10],
                                "time": child.attrib.get("time"),
                            },
                            remediation=str(meta.get("remediation") or "")[:4000],
                            frameworks=_extract_frameworks_from_idents(idents),
                            references=list(meta.get("references", []))[:20],
                        )
                    )

    framework = _detect_framework(" ".join(framework_hints))
    return NormalizedComplianceAssessment(
        source_engine="openscap",
        framework=framework,
        benchmark_name=benchmark_name[:300],
        benchmark_version=benchmark_version[:100] if benchmark_version else None,
        profile_name=profile_name[:200] if profile_name else None,
        target_host=detected_target[:255],
        controls=controls,
        engine_version=engine_version,
        raw_summary={
            "rules_indexed": len(rules_by_id),
            "controls_evaluated": len(controls),
            "profile": profile_name,
        },
    )


def _validate_safe_path(path_str: str, label: str) -> Path:
    if not path_str or "\x00" in path_str:
        raise EngineConfigError(f"Invalid {label}")
    p = Path(path_str)
    if ".." in p.parts:
        raise EngineConfigError(f"{label} must not contain path traversal segments")
    return p


class OpenSCAPAdapter(ScannerEngineAdapter):
    """OpenSCAP (`oscap`) compliance auditing adapter."""

    engine_kind: EngineKind = "openscap"

    def _binary(self) -> str:
        configured = str(self.config.config.get("binary_path") or "").strip()
        if configured:
            p = _validate_safe_path(configured, "oscap binary path")
            if p.exists():
                return str(p)
            raise EngineExecutionError(f"Configured oscap binary not found: {p}")
        found = shutil.which("oscap")
        if not found:
            raise EngineExecutionError(
                "OpenSCAP CLI (`oscap`) is not installed on this host. "
                "Install `openscap-scanner` / `libopenscap` "
                "or configure the OpenSCAP worker container."
            )
        return found

    def check_health(self) -> EngineHealth:
        started = time.perf_counter()
        try:
            binary = self._binary()
            proc = subprocess.run(  # noqa: S603  # fixed argv list, shell=False
                [binary, "--version"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            latency = round((time.perf_counter() - started) * 1000, 1)
            output = (proc.stdout or proc.stderr or "").strip()
            m = _VERSION_RE.search(output)
            version = (
                f"oscap {m.group(1)}" if m else output.splitlines()[0][:80] if output else "oscap"
            )
            if proc.returncode == 0:
                return EngineHealth(
                    status="healthy",
                    version=version,
                    latency_ms=latency,
                    message="OpenSCAP CLI is installed and ready",
                )
            return EngineHealth(
                status="degraded",
                version=version,
                latency_ms=latency,
                message=f"oscap --version exited with code {proc.returncode}",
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
        profile = str(
            request.options.get("profile")
            or self.config.config.get("default_profile")
            or "xccdf_org.ssgproject.content_profile_standard"
        ).strip()
        if not _SAFE_PROFILE_RE.fullmatch(profile):
            raise EngineConfigError(f"Invalid OpenSCAP profile identifier: {profile!r}")

        datastream_raw = str(
            request.options.get("datastream_path")
            or self.config.config.get("datastream_path")
            or "/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml"
        ).strip()
        datastream = _validate_safe_path(datastream_raw, "SCAP datastream path")

        try:
            binary = self._binary()
            if not datastream.exists():
                raise EngineExecutionError(
                    f"SCAP datastream file not found at {datastream}. "
                    "Install `scap-security-guide` or configure `datastream_path`."
                )
            health = self.check_health()
            assessments: list[NormalizedComplianceAssessment] = []
            with tempfile.TemporaryDirectory(prefix="vulnex-oscap-") as tmpdir:
                arf_path = Path(tmpdir) / "results-arf.xml"
                # Note: `oscap xccdf eval` returns 0 (all pass) or 2 (at least one fail).
                cmd = [
                    binary,
                    "xccdf",
                    "eval",
                    "--profile",
                    profile,
                    "--results-arf",
                    str(arf_path),
                    str(datastream),
                ]
                proc = subprocess.run(  # noqa: S603  # validated argv list, shell=False
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=min(request.timeout_seconds, self.config.timeout_seconds),
                    check=False,
                )
                if proc.returncode not in (0, 2) or not arf_path.exists():
                    err_out = (proc.stderr or proc.stdout)[:400]
                    raise EngineExecutionError(
                        f"oscap exited with code {proc.returncode}: {err_out}"
                    )
                arf_xml = arf_path.read_text(encoding="utf-8", errors="replace")
                for target in targets:
                    assessments.append(
                        parse_openscap_arf_xml(
                            arf_xml,
                            target_host=target,
                            engine_version=health.version,
                        )
                    )

            return EngineScanResult(
                engine="openscap",
                status="completed",
                engine_version=health.version,
                compliance_assessments=assessments,
                raw_summary={
                    "profile": profile,
                    "datastream": str(datastream),
                    "assessments_count": len(assessments),
                },
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineScanResult(
                engine="openscap",
                status="failed",
                error=str(exc)[:1000],
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
