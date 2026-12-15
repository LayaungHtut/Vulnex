"""Greenbone OpenVAS / GVM (GMP) vulnerability scanner adapter (Priority 1).

Reference: https://github.com/greenbone/openvas-scanner and https://github.com/greenbone
Supports GMP XML over TLS (`tls://host:9390`), Unix domain socket (`unix:///run/gvmd/gvmd.sock`),
or an HTTP/HTTPS GMP bridge, plus standalone OpenVAS XML report parsing.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse
from xml.sax.saxutils import escape as xml_escape

import httpx

from vulnex.engines.base import (
    ConfidenceLevel,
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

# Standard Greenbone Community Edition scan config UUIDs (safe defaults, never destructive).
OPENVAS_SCAN_CONFIGS = {
    "safe": "8715c877-47a0-438d-98a3-27c7a6ab2196",  # Discovery
    "standard": "daba56c8-73ec-11df-a475-002264764cea",  # Full and fast
    "deep": "698f691e-7489-11df-9d8c-002264764cea",  # Full and deep (non-destructive)
}
OPENVAS_DEFAULT_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"  # OpenVAS Default
OPENVAS_XML_FORMAT = "a994b278-1f62-11e1-96ac-406186ea4fc5"

_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)$", re.IGNORECASE)
_DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)


def _safe_parse_xml(xml_text: str) -> ET.Element:
    """Parse XML while rejecting DOCTYPE/ENTITY declarations (XXE prevention)."""
    if _DTD_RE.search(xml_text[:4096]):
        raise EngineExecutionError("XML document contains disallowed DOCTYPE/ENTITY declaration")
    try:
        return ET.fromstring(xml_text)  # noqa: S314  # DTD/ENTITY rejected above
    except ET.ParseError as exc:
        raise EngineExecutionError(f"Malformed OpenVAS XML response: {exc}") from exc


def _parse_port(port_str: str | None) -> int | None:
    if not port_str:
        return None
    m = _PORT_RE.match(port_str.strip())
    if not m:
        return None
    port = int(m.group(1))
    return port if 1 <= port <= 65535 else None


def _qod_to_confidence(qod: int | None) -> ConfidenceLevel:
    if qod is None:
        return "probable"
    if qod >= 80:
        return "confirmed"
    if qod >= 50:
        return "probable"
    return "potential"


def parse_openvas_xml_report(
    xml_text: str,
    *,
    allowed_targets: set[str] | None = None,
) -> list[NormalizedFinding]:
    """Parse a Greenbone/OpenVAS XML report into normalized VULNEX findings."""
    root = _safe_parse_xml(xml_text)
    results = root.findall(".//results/result")
    if not results and root.tag == "result":
        results = [root]

    findings: list[NormalizedFinding] = []
    for res in results:
        host_el = res.find("host")
        host = (host_el.text or "").strip() if host_el is not None else ""
        if not host:
            continue
        if allowed_targets is not None and host not in allowed_targets:
            continue

        nvt = res.find("nvt")
        oid = (nvt.attrib.get("oid", "") if nvt is not None else "").strip() or "unknown"
        name = (
            res.findtext("name") or (nvt.findtext("name") if nvt is not None else "") or ""
        ).strip()
        if not name:
            name = f"OpenVAS finding {oid}"

        port_raw = (res.findtext("port") or "").strip()
        port = _parse_port(port_raw)

        sev_raw = (res.findtext("severity") or "").strip()
        threat = (res.findtext("threat") or "Log").strip()
        cvss_score: float | None = None
        if sev_raw:
            try:
                val = float(sev_raw)
                if 0.0 <= val <= 10.0:
                    cvss_score = round(val, 1)
            except ValueError:
                cvss_score = None
        severity = severity_from_cvss(cvss_score, fallback=threat)
        score = cvss_score if cvss_score is not None else default_cvss_for_severity(severity)

        cvss_version: str | None = None
        if nvt is not None:
            for sev_node in nvt.findall(".//severities/severity"):
                s_type = sev_node.attrib.get("type", "")
                if "cvss_base_v3" in s_type:
                    cvss_version = "3.1"
                elif "cvss_base_v2" in s_type and not cvss_version:
                    cvss_version = "2.0"

        description = (res.findtext("description") or "").strip()
        tags_text = (nvt.findtext("tags") or "") if nvt is not None else ""
        solution = (nvt.findtext("solution") or "").strip() if nvt is not None else ""
        if not solution and "solution=" in tags_text:
            for part in tags_text.split("|"):
                if part.startswith("solution="):
                    solution = part.removeprefix("solution=").strip()
                    break

        refs_list: list[str] = []
        cve_blobs = [description, tags_text]
        if nvt is not None:
            for ref in nvt.findall(".//refs/ref"):
                ref_type = (ref.attrib.get("type") or "").lower()
                ref_id = (ref.attrib.get("id") or "").strip()
                if ref_id:
                    cve_blobs.append(ref_id)
                    if ref_type == "url" or ref_id.startswith(("http://", "https://")):
                        refs_list.append(ref_id)
            cve_text = nvt.findtext("cve") or ""
            if cve_text and cve_text.upper() != "NOCVE":
                cve_blobs.append(cve_text)

        cves = extract_cves(*cve_blobs)
        cwes = extract_cwes(*cve_blobs)

        qod_val: int | None = None
        qod_text = res.findtext("qod/value")
        if qod_text and qod_text.strip().isdigit():
            qod_val = int(qod_text.strip())

        category: Any = (
            "vulnerability" if (cves or severity in ("critical", "high")) else "misconfiguration"
        )
        if severity == "info":
            category = "exposure"

        findings.append(
            NormalizedFinding(
                source_engine="openvas",
                check_id=f"openvas:{oid}",
                target=host,
                title=name[:300],
                description=(description or tags_text or name)[:4000],
                severity=severity,
                cvss_score=score,
                cvss_version=cvss_version,
                cves=cves,
                cwes=cwes,
                port=port,
                address=host if _looks_like_ip(host) else None,
                affected_component=port_raw or None,
                category=category,
                confidence=_qod_to_confidence(qod_val),
                evidence={
                    "nvt_oid": oid,
                    "port": port_raw,
                    "qod": qod_val,
                    "threat": threat,
                    "result_id": res.attrib.get("id"),
                },
                remediation=solution[:4000],
                references=refs_list[:20],
                raw_output={
                    "oid": oid,
                    "threat": threat,
                    "severity": sev_raw,
                    "tags": tags_text[:1000],
                },
            )
        )
    return findings


def _looks_like_ip(value: str) -> bool:
    parts = value.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


class OpenVASAdapter(ScannerEngineAdapter):
    """Greenbone OpenVAS (GMP) scanner adapter."""

    engine_kind: EngineKind = "openvas"

    def __init__(self, config: EngineConfig, *, http_client: httpx.Client | None = None) -> None:
        super().__init__(config)
        self._http = http_client

    def _send_gmp(self, xml_command: str) -> ET.Element:
        """Send a single GMP XML command over HTTP bridge, TLS socket, or Unix socket."""
        url = validate_endpoint_url(self.config.endpoint_url)
        parsed = urlparse(url)
        timeout = min(self.config.timeout_seconds, 60)

        if parsed.scheme in ("http", "https"):
            client = self._http or httpx.Client(verify=self.config.verify_tls, timeout=timeout)
            try:
                resp = client.post(
                    url,
                    content=xml_command.encode("utf-8"),
                    headers={"Content-Type": "application/xml"},
                )
                resp.raise_for_status()
                return _safe_parse_xml(resp.text)
            except httpx.HTTPError as exc:
                raise EngineExecutionError(f"OpenVAS HTTP GMP request failed: {exc}") from exc
            finally:
                if self._http is None:
                    client.close()

        if parsed.scheme == "unix":
            sock_path = parsed.path
            if not sock_path or not hasattr(socket, "AF_UNIX"):
                raise EngineExecutionError("Unix domain sockets are not available on this platform")
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    s.connect(sock_path)
                    s.sendall(xml_command.encode("utf-8"))
                    data = self._recv_xml(s)
                return _safe_parse_xml(data)
            except OSError as exc:
                raise EngineExecutionError(f"OpenVAS Unix socket error: {exc}") from exc

        # tls://host:9390
        host = parsed.hostname or ""
        port = parsed.port or 9390
        ctx = ssl.create_default_context()
        if not self.config.verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with (
                socket.create_connection((host, port), timeout=timeout) as raw_sock,
                ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock,
            ):
                tls_sock.settimeout(timeout)
                tls_sock.sendall(xml_command.encode("utf-8"))
                data = self._recv_xml(tls_sock)
            return _safe_parse_xml(data)
        except OSError as exc:
            raise EngineExecutionError(f"OpenVAS TLS GMP connection failed: {exc}") from exc

    @staticmethod
    def _recv_xml(sock: socket.socket) -> str:
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"</" in chunk and chunk.rstrip().endswith(b">"):
                # Try parsing incrementally to detect complete GMP XML frame.
                text_so_far = b"".join(chunks).decode("utf-8", errors="replace")
                try:
                    _safe_parse_xml(text_so_far)
                    return text_so_far
                except EngineExecutionError:
                    continue
        return b"".join(chunks).decode("utf-8", errors="replace")

    def _auth_xml(self) -> str:
        username = xml_escape(str(self.config.credentials.get("username", "")))
        password = xml_escape(str(self.config.credentials.get("password", "")))
        if not username or not password:
            raise EngineExecutionError("OpenVAS credentials (username and password) are required")
        return (
            f"<authenticate><credentials>"
            f"<username>{username}</username><password>{password}</password>"
            f"</credentials></authenticate>"
        )

    def check_health(self) -> EngineHealth:
        started = time.perf_counter()
        try:
            validate_endpoint_url(self.config.endpoint_url)
            resp = self._send_gmp("<get_version/>")
            version = resp.findtext("version") or resp.attrib.get("status_text")
            status_code = resp.attrib.get("status", "")
            latency = round((time.perf_counter() - started) * 1000, 1)
            if status_code.startswith("2"):
                return EngineHealth(
                    status="healthy",
                    version=f"GMP {version}" if version else "GMP",
                    latency_ms=latency,
                    message="Connected to Greenbone OpenVAS GMP",
                )
            return EngineHealth(
                status="degraded",
                version=version,
                latency_ms=latency,
                message=(
                    f"Unexpected GMP status {status_code}: {resp.attrib.get('status_text', '')}"
                ),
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
        config_id = str(
            request.options.get("scan_config_id")
            or self.config.config.get("scan_config_id")
            or OPENVAS_SCAN_CONFIGS.get(request.intensity, OPENVAS_SCAN_CONFIGS["safe"])
        )
        scanner_id = str(self.config.config.get("scanner_id") or OPENVAS_DEFAULT_SCANNER)
        port_list_id = str(
            self.config.config.get("port_list_id") or "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
        )
        hosts_csv = xml_escape(",".join(targets))
        scan_name = xml_escape(f"VULNEX-{started_at.strftime('%Y%m%dT%H%M%SZ')}")

        try:
            auth = self._auth_xml()
            ver_el = self._send_gmp("<get_version/>")
            version = ver_el.findtext("version")

            target_resp = self._send_gmp(
                f"<commands>{auth}"
                f"<create_target><name>{scan_name}</name><hosts>{hosts_csv}</hosts>"
                f'<port_list id="{xml_escape(port_list_id)}"/></create_target></commands>'
            )
            target_id = (target_resp.find(".//create_target_response") or target_resp).attrib.get(
                "id"
            )
            if not target_id:
                raise EngineExecutionError("OpenVAS did not return a target_id")

            task_resp = self._send_gmp(
                f"<commands>{auth}"
                f"<create_task><name>{scan_name}</name>"
                f'<config id="{xml_escape(config_id)}"/>'
                f'<target id="{xml_escape(target_id)}"/>'
                f'<scanner id="{xml_escape(scanner_id)}"/>'
                f"</create_task></commands>"
            )
            task_id = (task_resp.find(".//create_task_response") or task_resp).attrib.get("id")
            if not task_id:
                raise EngineExecutionError("OpenVAS did not return a task_id")

            start_resp = self._send_gmp(
                f'<commands>{auth}<start_task task_id="{xml_escape(task_id)}"/></commands>'
            )
            report_id = start_resp.findtext(".//report_id")

            # Poll task until completion or timeout.
            deadline = time.monotonic() + request.timeout_seconds
            poll_interval = float(request.options.get("poll_interval_seconds", 5.0))
            final_status = "Running"
            while time.monotonic() < deadline:
                status_resp = self._send_gmp(
                    f'<commands>{auth}<get_tasks task_id="{xml_escape(task_id)}"/></commands>'
                )
                task_status = (status_resp.findtext(".//task/status") or "").strip()
                if task_status in ("Done", "Stopped", "Interrupted"):
                    final_status = task_status
                    report_id = report_id or status_resp.findtext(".//last_report/report/@id")
                    break
                time.sleep(min(poll_interval, max(0.1, deadline - time.monotonic())))

            if final_status != "Done" or not report_id:
                return EngineScanResult(
                    engine="openvas",
                    status="cancelled" if final_status == "Stopped" else "failed",
                    external_id=task_id,
                    engine_version=f"GMP {version}" if version else None,
                    error=f"OpenVAS task ended with status {final_status!r}",
                    started_at=started_at,
                    finished_at=datetime.now(UTC),
                )

            report_resp = self._send_gmp(
                f'<commands>{auth}<get_reports report_id="{xml_escape(report_id)}" '
                f'format_id="{OPENVAS_XML_FORMAT}" details="1"/></commands>'
            )
            xml_str = ET.tostring(report_resp, encoding="unicode")
            findings = parse_openvas_xml_report(xml_str, allowed_targets=set(targets))
            return EngineScanResult(
                engine="openvas",
                status="completed",
                external_id=task_id,
                engine_version=f"GMP {version}" if version else None,
                findings=findings,
                raw_summary={
                    "task_id": task_id,
                    "report_id": report_id,
                    "targets_count": len(targets),
                    "findings_count": len(findings),
                },
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )
        except Exception as exc:  # noqa: BLE001
            return EngineScanResult(
                engine="openvas",
                status="failed",
                error=str(exc)[:1000],
                started_at=started_at,
                finished_at=datetime.now(UTC),
            )

    def cancel_scan(self, external_id: str) -> bool:
        try:
            auth = self._auth_xml()
            resp = self._send_gmp(
                f'<commands>{auth}<stop_task task_id="{xml_escape(external_id)}"/></commands>'
            )
            stop_el = resp.find(".//stop_task_response") or resp
            return stop_el.attrib.get("status", "").startswith("2")
        except Exception:  # noqa: BLE001
            return False
