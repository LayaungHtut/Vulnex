"""Common modular scanning engine interface, normalized schemas, and SSRF/scope guards."""

from __future__ import annotations

import hashlib
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from ipaddress import ip_address
from typing import Any, Literal
from urllib.parse import urlparse

from vulnex_worker_protocol.targets import (
    ASSET_MIN_PREFIX,
    ScopeEntry,
    TargetError,
    parse,
    scope_problem,
)

EngineKind = Literal["openvas", "wazuh", "openscap", "nuclei", "defectdojo"]
HealthState = Literal["healthy", "degraded", "unreachable", "unconfigured"]
SeverityLevel = Literal["critical", "high", "medium", "low", "info"]
ConfidenceLevel = Literal["confirmed", "probable", "potential", "unknown"]
ComplianceStatus = Literal["passed", "failed", "not_applicable", "unknown"]
ComplianceFramework = Literal["cis", "nist_800_53", "nist_csf", "pci_dss", "iso_27001", "custom"]

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)

# Cloud metadata & link-local addresses must never be contacted as scanner API endpoints (SSRF).
_BLOCKED_ENDPOINT_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "100.100.100.200",
}


class EngineConfigError(ValueError):
    """Invalid or unsafe scanner configuration."""


class EngineExecutionError(RuntimeError):
    """Scanner execution or communication failure."""


def validate_endpoint_url(url: str, *, allow_empty: bool = False) -> str:
    """Validate an integration endpoint URL against SSRF and scheme abuse."""
    cleaned = url.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise EngineConfigError("Endpoint URL is required")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https", "tls", "unix"):
        raise EngineConfigError(
            f"Unsupported endpoint scheme {parsed.scheme!r}; use https, http, tls, or unix"
        )
    if parsed.scheme in ("http", "https", "tls"):
        host = (parsed.hostname or "").lower()
        if not host:
            raise EngineConfigError("Endpoint URL must include a hostname or IP address")
        if host in _BLOCKED_ENDPOINT_HOSTS:
            raise EngineConfigError(f"Endpoint host {host!r} is not allowed (metadata service)")
        try:
            addr = ip_address(host)
        except ValueError:
            addr = None
        if addr is not None and (addr.is_link_local or addr.is_multicast or addr.is_unspecified):
            raise EngineConfigError(f"Endpoint IP {host!r} is in a blocked range")
    return cleaned.rstrip("/")


def validate_authorized_targets(targets: list[str], scope_entries: list[ScopeEntry]) -> list[str]:
    """Re-verify every target against authorized scope entries before passing to any engine."""
    validated: list[str] = []
    for raw in targets:
        try:
            target = parse(raw, min_prefix=ASSET_MIN_PREFIX)
        except TargetError as exc:
            raise EngineConfigError(f"Invalid target {raw!r}: {exc}") from exc
        problem = scope_problem(target, scope_entries)
        if problem:
            raise EngineConfigError(f"Target {raw!r} is outside authorized scope: {problem}")
        validated.append(target.value)
    if not validated:
        raise EngineConfigError("At least one authorized target is required")
    return validated


def severity_from_cvss(score: float | None, fallback: str = "info") -> SeverityLevel:
    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"
        return "info"
    norm = fallback.strip().lower()
    if norm in ("critical", "crit"):
        return "critical"
    if norm in ("high",):
        return "high"
    if norm in ("medium", "med", "moderate"):
        return "medium"
    if norm in ("low",):
        return "low"
    return "info"


def default_cvss_for_severity(severity: SeverityLevel) -> float:
    return {
        "critical": 9.5,
        "high": 7.5,
        "medium": 5.3,
        "low": 3.1,
        "info": 0.0,
    }[severity]


def extract_cves(*texts: str) -> list[str]:
    found: set[str] = set()
    for t in texts:
        if t:
            found.update(m.upper() for m in CVE_RE.findall(t))
    return sorted(found)


def extract_cwes(*texts: str) -> list[str]:
    found: set[str] = set()
    for t in texts:
        if t:
            found.update(m.upper() for m in CWE_RE.findall(t))
    return sorted(found)


def make_dedupe_key(
    source_engine: str,
    target: str,
    port: int | None,
    stable_id: str,
) -> str:
    """Build a deterministic deduplication key <= 300 chars."""
    raw = f"{source_engine}:{target}:{port or 0}:{stable_id}"
    if len(raw) <= 280:
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return f"{source_engine}:{target}:{port or 0}:sha256:{digest}"


@dataclass(frozen=True)
class EngineConfig:
    """Decrypted runtime configuration passed to a scanner engine adapter."""

    integration_id: str
    engine: EngineKind
    name: str
    endpoint_url: str
    config: dict[str, Any] = field(default_factory=dict)
    credentials: dict[str, Any] = field(default_factory=dict)
    verify_tls: bool = True
    timeout_seconds: int = 300
    max_concurrent_scans: int = 2
    rate_limit_rpm: int = 60


@dataclass(frozen=True)
class EngineHealth:
    """Result of a live connection and version health check."""

    status: HealthState
    version: str | None = None
    latency_ms: float | None = None
    message: str = ""
    checked_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True)
class NormalizedFinding:
    """Common internal finding schema normalized across all scanning engines."""

    source_engine: EngineKind
    check_id: str
    target: str
    title: str
    description: str
    severity: SeverityLevel
    cvss_score: float
    cvss_version: str | None = None
    cves: list[str] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    port: int | None = None
    address: str | None = None
    affected_component: str | None = None
    category: Literal["vulnerability", "misconfiguration", "exposure"] = "vulnerability"
    confidence: ConfidenceLevel = "probable"
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    raw_output: dict[str, Any] = field(default_factory=dict)
    detected_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @property
    def dedupe_key(self) -> str:
        stable = self.cves[0] if self.cves else self.check_id
        return make_dedupe_key(self.source_engine, self.target, self.port, stable)


@dataclass(frozen=True)
class NormalizedComplianceControl:
    """Common compliance control evaluation result (OpenSCAP / Wazuh SCA)."""

    control_id: str
    title: str
    status: ComplianceStatus
    severity: SeverityLevel = "medium"
    category: str = "configuration"
    description: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    frameworks: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class NormalizedComplianceAssessment:
    """Normalized compliance assessment from OpenSCAP or Wazuh SCA."""

    source_engine: Literal["openscap", "wazuh"]
    framework: ComplianceFramework
    benchmark_name: str
    target_host: str
    controls: list[NormalizedComplianceControl] = field(default_factory=list)
    benchmark_version: str | None = None
    profile_name: str | None = None
    engine_version: str | None = None
    raw_summary: dict[str, Any] = field(default_factory=dict)
    assessed_at: datetime = field(default_factory=lambda: datetime.now(UTC))


@dataclass(frozen=True)
class EngineScanRequest:
    """Authorized scan request dispatched to an engine adapter."""

    targets: list[str]
    scope_entries: list[ScopeEntry]
    intensity: Literal["safe", "standard", "deep"] = "safe"
    timeout_seconds: int = 1800
    options: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EngineScanResult:
    """Normalized output of an engine scan or synchronization run."""

    engine: EngineKind
    status: Literal["completed", "failed", "cancelled", "running"]
    external_id: str | None = None
    engine_version: str | None = None
    findings: list[NormalizedFinding] = field(default_factory=list)
    compliance_assessments: list[NormalizedComplianceAssessment] = field(default_factory=list)
    raw_summary: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None


class ScannerEngineAdapter(ABC):
    """Base interface implemented by every modular scanning engine adapter."""

    engine_kind: EngineKind

    def __init__(self, config: EngineConfig) -> None:
        self.config = config

    @abstractmethod
    def check_health(self) -> EngineHealth:
        """Verify connectivity, authentication, and detect engine version."""

    @abstractmethod
    def run_scan(self, request: EngineScanRequest) -> EngineScanResult:
        """Execute an authorized assessment or sync against validated targets."""

    def cancel_scan(self, external_id: str) -> bool:
        """Attempt to cancel a running external scan. Returns True if cancelled."""
        return False
