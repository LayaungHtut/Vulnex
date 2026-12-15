"""Engine adapter registry and metadata catalog."""

from __future__ import annotations

from dataclasses import dataclass

from vulnex.engines.base import EngineConfig, EngineKind, ScannerEngineAdapter
from vulnex.engines.defectdojo import DefectDojoAdapter
from vulnex.engines.nuclei import NucleiAdapter
from vulnex.engines.openscap import OpenSCAPAdapter
from vulnex.engines.openvas import OpenVASAdapter
from vulnex.engines.wazuh import WazuhAdapter


@dataclass(frozen=True)
class EngineDescriptor:
    kind: EngineKind
    display_name: str
    priority: int
    repository_url: str
    purpose: str
    capabilities: tuple[str, ...]
    credential_fields: tuple[str, ...]
    requires_endpoint_url: bool


ENGINE_CATALOG: dict[EngineKind, EngineDescriptor] = {
    "openvas": EngineDescriptor(
        kind="openvas",
        display_name="Greenbone OpenVAS (GMP)",
        priority=1,
        repository_url="https://github.com/greenbone/openvas-scanner",
        purpose=(
            "Network vulnerability scanning, service discovery, CVE identification, "
            "and CVSS risk classification."
        ),
        capabilities=("network_vuln_scan", "cve_detection", "xml_report_import"),
        credential_fields=("username", "password"),
        requires_endpoint_url=True,
    ),
    "wazuh": EngineDescriptor(
        kind="wazuh",
        display_name="Wazuh Manager",
        priority=2,
        repository_url="https://github.com/wazuh/wazuh",
        purpose=(
            "Endpoint vulnerability detection, agent-based system auditing, "
            "and Security Configuration Assessment (SCA)."
        ),
        capabilities=("endpoint_vuln_detection", "sca_compliance", "agent_inventory"),
        credential_fields=("username", "password"),
        requires_endpoint_url=True,
    ),
    "openscap": EngineDescriptor(
        kind="openscap",
        display_name="OpenSCAP",
        priority=3,
        repository_url="https://github.com/OpenSCAP/openscap",
        purpose=(
            "SCAP configuration compliance auditing "
            "(CIS, NIST SP 800-53, NIST CSF, PCI DSS, ISO 27001)."
        ),
        capabilities=("scap_compliance", "arf_xml_import", "cis_benchmarks"),
        credential_fields=(),
        requires_endpoint_url=False,
    ),
    "nuclei": EngineDescriptor(
        kind="nuclei",
        display_name="ProjectDiscovery Nuclei",
        priority=4,
        repository_url="https://github.com/projectdiscovery/nuclei",
        purpose=(
            "Template-based CVE, HTTP, web application, "
            "and network service vulnerability detection."
        ),
        capabilities=("template_vuln_scan", "web_security_checks", "jsonl_import"),
        credential_fields=(),
        requires_endpoint_url=False,
    ),
    "defectdojo": EngineDescriptor(
        kind="defectdojo",
        display_name="DefectDojo",
        priority=5,
        repository_url="https://github.com/DefectDojo/django-DefectDojo",
        purpose=(
            "Centralized vulnerability aggregation, deduplication, "
            "remediation tracking, and historical reporting."
        ),
        capabilities=("finding_sync_pull", "finding_sync_push", "centralized_reporting"),
        credential_fields=("api_key",),
        requires_endpoint_url=True,
    ),
}

_ADAPTERS: dict[EngineKind, type[ScannerEngineAdapter]] = {
    "openvas": OpenVASAdapter,
    "wazuh": WazuhAdapter,
    "openscap": OpenSCAPAdapter,
    "nuclei": NucleiAdapter,
    "defectdojo": DefectDojoAdapter,
}


def get_adapter(config: EngineConfig) -> ScannerEngineAdapter:
    """Instantiate the appropriate scanner adapter for `config.engine`."""
    cls = _ADAPTERS[config.engine]
    return cls(config)
