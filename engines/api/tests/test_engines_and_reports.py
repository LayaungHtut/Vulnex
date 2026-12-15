"""Comprehensive unit tests for modular scanner engines, parsers, crypto, schedules, and reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from vulnex.engines.base import (
    EngineConfig,
    EngineConfigError,
    EngineExecutionError,
    EngineScanRequest,
    validate_authorized_targets,
    validate_endpoint_url,
)
from vulnex.engines.crypto import (
    CredentialError,
    decrypt_credentials,
    derive_key,
    encrypt_credentials,
)
from vulnex.engines.defectdojo import DefectDojoAdapter, parse_defectdojo_findings
from vulnex.engines.nuclei import NucleiAdapter, parse_nuclei_jsonl, validate_nuclei_tags
from vulnex.engines.openscap import parse_openscap_arf_xml
from vulnex.engines.openvas import OpenVASAdapter, parse_openvas_xml_report
from vulnex.engines.registry import ENGINE_CATALOG, get_adapter
from vulnex.engines.wazuh import (
    WazuhAdapter,
    parse_wazuh_sca_assessment,
    parse_wazuh_vulnerabilities,
)
from vulnex.reports import render_report_csv, render_report_html, render_report_pdf
from vulnex.schedules import compute_next_run
from vulnex_worker_protocol.targets import parse_scope_entry

# ---- Credential encryption ----


def test_credential_encryption_round_trip_and_tamper_detection() -> None:
    key = derive_key("super-secret-master-key")
    payload = {"username": "admin", "password": "s3cr3t-password!"}
    blob = encrypt_credentials(payload, key)
    assert b"s3cr3t-password!" not in blob
    assert decrypt_credentials(blob, key) == payload

    wrong_key = derive_key("other-key")
    with pytest.raises(CredentialError):
        decrypt_credentials(blob, wrong_key)

    tampered = bytearray(blob)
    tampered[-1] ^= 0xFF
    with pytest.raises(CredentialError):
        decrypt_credentials(bytes(tampered), key)


# ---- SSRF & Scope validation ----


def test_endpoint_url_validation_blocks_ssrf_and_bad_schemes() -> None:
    assert validate_endpoint_url("https://wazuh.internal:55000/") == "https://wazuh.internal:55000"
    assert validate_endpoint_url("tls://openvas.lab:9390") == "tls://openvas.lab:9390"
    assert validate_endpoint_url("", allow_empty=True) == ""

    for bad in (
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/",
        "file:///etc/passwd",
        "ftp://scanner.local",
        "http://0.0.0.0:8000",
    ):
        with pytest.raises(EngineConfigError):
            validate_endpoint_url(bad)


def test_authorized_target_scope_enforcement() -> None:
    entries = [
        parse_scope_entry("10.50.0.0/16", exclude=False),
        parse_scope_entry("10.50.9.0/24", exclude=True),
    ]
    assert validate_authorized_targets(["10.50.1.10"], entries) == ["10.50.1.10"]
    with pytest.raises(EngineConfigError):
        validate_authorized_targets(["10.50.9.5"], entries)
    with pytest.raises(EngineConfigError):
        validate_authorized_targets(["192.168.1.1"], entries)
    with pytest.raises(EngineConfigError):
        validate_authorized_targets(["169.254.169.254"], entries)


# ---- OpenVAS (Priority 1) ----


SAMPLE_OPENVAS_XML = """<?xml version="1.0"?>
<get_reports_response status="200" status_text="OK">
  <report id="rep-1">
    <results>
      <result id="res-1">
        <name>OpenSSH Remote Code Execution (CVE-2024-6387)</name>
        <host>10.50.1.10</host>
        <port>22/tcp</port>
        <threat>High</threat>
        <severity>8.1</severity>
        <qod><value>85</value></qod>
        <description>RegreSSHion signal handler race condition CWE-362.</description>
        <nvt oid="1.3.6.1.4.1.25623.1.0.152500">
          <name>OpenSSH Remote Code Execution</name>
          <solution>Upgrade OpenSSH to 9.8p1 or later.</solution>
          <severities><severity type="cvss_base_v3"><value>8.1</value></severity></severities>
          <refs>
            <ref type="cve" id="CVE-2024-6387"/>
            <ref type="url" id="https://www.openssh.com/txt/release-9.8"/>
          </refs>
        </nvt>
      </result>
      <result id="res-2">
        <name>Out of Scope Host Finding</name>
        <host>192.168.99.99</host>
        <port>80/tcp</port>
        <severity>5.0</severity>
      </result>
    </results>
  </report>
</get_reports_response>
"""


def test_openvas_xml_parser_and_xxe_rejection() -> None:
    findings = parse_openvas_xml_report(SAMPLE_OPENVAS_XML, allowed_targets={"10.50.1.10"})
    assert len(findings) == 1
    f = findings[0]
    assert f.source_engine == "openvas"
    assert f.severity == "high"
    assert f.cvss_score == 8.1
    assert f.cvss_version == "3.1"
    assert f.port == 22
    assert f.cves == ["CVE-2024-6387"]
    assert f.cwes == ["CWE-362"]
    assert f.confidence == "confirmed"
    assert "Upgrade OpenSSH" in f.remediation
    assert "https://www.openssh.com/txt/release-9.8" in f.references

    with pytest.raises(EngineExecutionError):
        parse_openvas_xml_report("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><r/>")


def test_openvas_health_check_mocked() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=(
                '<get_version_response status="200" status_text="OK">'
                "<version>22.4</version></get_version_response>"
            ),
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = EngineConfig(
        integration_id="id-1",
        engine="openvas",
        name="Lab OpenVAS",
        endpoint_url="https://openvas.internal:9390",
    )
    health = OpenVASAdapter(cfg, http_client=client).check_health()
    assert health.status == "healthy"
    assert health.version == "GMP 22.4"


# ---- Wazuh (Priority 2) ----


def test_wazuh_parsers_and_mocked_scan() -> None:
    vulns = parse_wazuh_vulnerabilities(
        [
            {
                "cve": "CVE-2023-38408",
                "name": "openssh-server",
                "version": "1:8.9p1-3",
                "severity": "Critical",
                "cvss3_score": 9.8,
                "status": "VALID",
                "title": "OpenSSH PKCS#11 remote execution",
                "external_references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-38408"],
            }
        ],
        agent_target="10.50.1.20",
        agent_id="001",
        agent_name="web-01",
    )
    assert len(vulns) == 1
    assert vulns[0].severity == "critical"
    assert vulns[0].cves == ["CVE-2023-38408"]
    assert vulns[0].confidence == "confirmed"

    sca = parse_wazuh_sca_assessment(
        {"policy_id": "cis_ubuntu22", "name": "CIS Ubuntu Linux 22.04 Benchmark", "score": 50},
        [
            {
                "id": 1001,
                "title": "Ensure SSH root login is disabled",
                "result": "passed",
                "compliance": [{"key": "cis", "value": "5.2.10"}],
            },
            {
                "id": 1002,
                "title": "Ensure password expiration is 365 days or less",
                "result": "failed",
                "remediation": "Set PASS_MAX_DAYS 365 in /etc/login.defs",
                "compliance": [{"key": "nist_800_53", "value": "IA-5"}],
            },
        ],
        agent_target="10.50.1.20",
        engine_version="4.9.0",
    )
    assert sca.framework == "cis"
    assert len(sca.controls) == 2
    assert sca.controls[0].status == "passed"
    assert sca.controls[1].status == "failed"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/security/user/authenticate":
            return httpx.Response(200, json={"data": {"token": "jwt-token"}})
        if req.url.path == "/":
            return httpx.Response(200, json={"data": {"api_version": "4.9.0"}})
        if req.url.path == "/agents":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [{"id": "001", "ip": "10.50.1.20", "name": "web-01"}]
                    }
                },
            )
        if req.url.path == "/vulnerability/001":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [
                            {
                                "cve": "CVE-2023-38408",
                                "name": "openssl",
                                "severity": "High",
                                "cvss3_score": 7.5,
                            }
                        ]
                    }
                },
            )
        if req.url.path == "/sca/001":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [{"policy_id": "cis_ubuntu22", "name": "CIS Ubuntu"}]
                    }
                },
            )
        if req.url.path == "/sca/001/checks/cis_ubuntu22":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": [{"id": 1, "title": "SSH check", "result": "passed"}]
                    }
                },
            )
        return httpx.Response(404)

    client = httpx.Client(
        base_url="https://wazuh.internal:55000", transport=httpx.MockTransport(handler)
    )
    cfg = EngineConfig(
        integration_id="id-2",
        engine="wazuh",
        name="Lab Wazuh",
        endpoint_url="https://wazuh.internal:55000",
        credentials={"username": "wazuh", "password": "secret"},
    )
    adapter = WazuhAdapter(cfg, http_client=client)
    assert adapter.check_health().status == "healthy"
    res = adapter.run_scan(
        EngineScanRequest(
            targets=["10.50.1.20"],
            scope_entries=[parse_scope_entry("10.50.0.0/16", exclude=False)],
        )
    )
    assert res.status == "completed"
    assert len(res.findings) == 1
    assert len(res.compliance_assessments) == 1


# ---- OpenSCAP (Priority 3) ----


SAMPLE_OPENSCAP_ARF = """<?xml version="1.0"?>
<asset-report-collection xmlns="http://scap.nist.gov/schema/asset-reporting-format/1.1"
  xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2">
  <xccdf:Benchmark id="xccdf_org.ssgproject.content_benchmark_UBUNTU_22-04">
    <xccdf:title>CIS Ubuntu 22.04 LTS Benchmark</xccdf:title>
    <xccdf:version>0.1.72</xccdf:version>
    <xccdf:Rule id="xccdf_rule_sshd_disable_root" severity="high">
      <xccdf:title>Disable SSH Root Login</xccdf:title>
      <xccdf:description>Root login over SSH should be disabled.</xccdf:description>
      <xccdf:ident>CIS-5.2.10</xccdf:ident>
      <xccdf:fixtext>Set PermitRootLogin no in /etc/ssh/sshd_config</xccdf:fixtext>
    </xccdf:Rule>
    <xccdf:Rule id="xccdf_rule_ufw_enabled" severity="medium">
      <xccdf:title>Ensure UFW Firewall is Active</xccdf:title>
      <xccdf:ident>NIST-800-53-SC-7</xccdf:ident>
    </xccdf:Rule>
  </xccdf:Benchmark>
  <xccdf:TestResult id="tr-1">
    <xccdf:profile idref="xccdf_org.ssgproject.content_profile_cis_level1_server"/>
    <xccdf:target>10.50.1.30</xccdf:target>
    <xccdf:rule-result idref="xccdf_rule_sshd_disable_root">
      <xccdf:result>pass</xccdf:result>
    </xccdf:rule-result>
    <xccdf:rule-result idref="xccdf_rule_ufw_enabled">
      <xccdf:result>fail</xccdf:result>
    </xccdf:rule-result>
  </xccdf:TestResult>
</asset-report-collection>
"""


def test_openscap_arf_parser_and_xxe_rejection() -> None:
    comp = parse_openscap_arf_xml(SAMPLE_OPENSCAP_ARF, engine_version="oscap 1.3.9")
    assert comp.source_engine == "openscap"
    assert comp.framework == "cis"
    assert comp.target_host == "10.50.1.30"
    assert len(comp.controls) == 2
    assert comp.controls[0].status == "passed"
    assert comp.controls[1].status == "failed"
    assert "PermitRootLogin" in comp.controls[0].remediation

    with pytest.raises(EngineExecutionError):
        parse_openscap_arf_xml("<!DOCTYPE x><x/>")


# ---- Nuclei (Priority 4) ----


def test_nuclei_jsonl_parser_and_tag_safety() -> None:
    line = json.dumps(
        {
            "template-id": "CVE-2024-21626",
            "host": "https://10.50.1.40:8443",
            "matched-at": "https://10.50.1.40:8443/api",
            "ip": "10.50.1.40",
            "matcher-status": True,
            "info": {
                "name": "Exposed Admin Endpoint",
                "severity": "high",
                "description": "Unauthenticated admin panel detected.",
                "remediation": "Restrict access behind authentication.",
                "tags": ["cve", "exposure"],
                "classification": {
                    "cve-id": ["CVE-2024-21626"],
                    "cwe-id": ["CWE-284"],
                    "cvss-score": 8.6,
                    "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
                },
                "reference": ["https://example.org/advisory"],
            },
        }
    )
    findings = parse_nuclei_jsonl(line, allowed_targets={"10.50.1.40"})
    assert len(findings) == 1
    assert findings[0].source_engine == "nuclei"
    assert findings[0].port == 8443
    assert findings[0].cves == ["CVE-2024-21626"]
    assert findings[0].cwes == ["CWE-284"]

    assert "cve" in validate_nuclei_tags(["cve", "misconfig"])
    with pytest.raises(EngineConfigError):
        validate_nuclei_tags(["dos"])
    with pytest.raises(EngineConfigError):
        validate_nuclei_tags(["fuzz"])


# ---- DefectDojo (Priority 5) ----


def test_defectdojo_parser_and_mocked_api() -> None:
    parsed = parse_defectdojo_findings(
        [
            {
                "id": 42,
                "title": "SQL Injection in Search",
                "description": "Parameter q is vulnerable.",
                "severity": "Critical",
                "cvssv3_score": 9.8,
                "cwe": 89,
                "cve": "CVE-2024-0001",
                "verified": True,
                "active": True,
                "is_mitigated": False,
                "false_p": False,
                "duplicate": False,
                "endpoints": [{"host": "10.50.1.50"}],
            },
            {
                "id": 43,
                "title": "Duplicate item",
                "duplicate": True,
                "endpoints": [{"host": "10.50.1.50"}],
            },
        ],
        allowed_targets={"10.50.1.50"},
    )
    assert len(parsed) == 1
    assert parsed[0].cwes == ["CWE-89"]
    assert parsed[0].severity == "critical"

    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("Authorization") == "Token dd-secret"
        if req.url.path == "/api/v2/system_settings/":
            return httpx.Response(200, json={"results": [{"time_zone": "UTC"}]})
        if req.url.path == "/api/v2/import-scan/":
            return httpx.Response(201, json={"test": 7, "finding_count": 1})
        return httpx.Response(404)

    client = httpx.Client(base_url="https://dojo.internal", transport=httpx.MockTransport(handler))
    cfg = EngineConfig(
        integration_id="id-5",
        engine="defectdojo",
        name="Central Dojo",
        endpoint_url="https://dojo.internal",
        config={"engagement_id": 12},
        credentials={"api_key": "dd-secret"},
    )
    adapter = DefectDojoAdapter(cfg, http_client=client)
    assert adapter.check_health().status == "healthy"
    pushed = adapter.push_findings([{"id": "1", "title": "Test", "severity": "high"}])
    assert pushed["test"] == 7


# ---- Schedules & Reports ----


def test_cron_next_run_computation() -> None:
    base = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    nxt = compute_next_run("30 12 * * *", after=base)
    assert nxt == datetime(2026, 12, 15, 12, 30, tzinfo=UTC)

    with pytest.raises(ValueError):
        compute_next_run("invalid cron")


def test_report_exporters_html_csv_pdf() -> None:
    payload = {
        "organization": "Acme Corp",
        "platform_version": "0.1.0",
        "generated_at": "2026-12-15T00:00:00Z",
        "executive_summary": "Summary with <script>alert(1)</script>",
        "methodology": "Authorized scan.",
        "limitations": "Point-in-time.",
        "statistics": {
            "assets_total": 2,
            "total_findings": 1,
            "by_severity": {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        },
        "engines": [
            {
                "name": "Lab OpenVAS",
                "engine": "openvas",
                "version": "GMP 22.4",
                "health_status": "healthy",
            }
        ],
        "findings": [
            {
                "id": "f-1",
                "title": "=CMD|' /C calc'!A0",
                "severity": "critical",
                "severity_score": 9.8,
                "risk_score": 95,
                "asset_target": "10.50.1.10",
                "port": 443,
                "source_engine": "openvas",
                "cves": ["CVE-2024-6387"],
                "cwes": ["CWE-362"],
                "status": "open",
                "first_seen_at": "2026-12-15T00:00:00Z",
                "last_seen_at": "2026-12-15T00:00:00Z",
                "remediation": "Patch immediately.",
            }
        ],
        "compliance": [],
    }
    html_doc = render_report_html("Q4 Report", "full_vulnerability", payload)
    assert "<script>" not in html_doc
    assert "&lt;script&gt;" in html_doc

    csv_doc = render_report_csv(payload)
    assert "'=CMD|" in csv_doc  # formula injection escaped

    pdf_bytes = render_report_pdf("Q4 Report", "full_vulnerability", payload)
    assert pdf_bytes.startswith(b"%PDF-1.4\n")
    assert pdf_bytes.rstrip().endswith(b"%%EOF")


def test_engine_registry_has_all_five_engines() -> None:
    assert set(ENGINE_CATALOG.keys()) == {"openvas", "wazuh", "openscap", "nuclei", "defectdojo"}
    for kind in ENGINE_CATALOG:
        adapter = get_adapter(
            EngineConfig(
                integration_id="x", engine=kind, name=kind, endpoint_url="https://example.test"
            )
        )
        assert adapter.engine_kind == kind
        assert (
            isinstance(adapter, (OpenVASAdapter, WazuhAdapter, NucleiAdapter, DefectDojoAdapter))
            or kind == "openscap"
        )
