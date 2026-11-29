"""Data models for Entra ID posture audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


@dataclass
class Finding:
    """Single security finding from an audit check."""

    check_id: str
    title: str
    severity: str
    description: str
    evidence: str
    remediation: str
    cis_benchmark: Optional[str] = None
    iso_27001: Optional[str] = None
    nist_csf: Optional[str] = None


@dataclass
class CheckResult:
    """Result of running one audit check category."""

    check_name: str
    passed: bool
    findings: list[Finding] = field(default_factory=list)


@dataclass
class TenantInfo:
    """Basic tenant metadata."""

    tenant_id: str
    display_name: str
    verified_domains: list[str] = field(default_factory=list)


@dataclass
class AuditReport:
    """Complete audit report for a tenant."""

    tenant: TenantInfo
    timestamp: datetime
    check_results: list[CheckResult] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    def compute_summary(self) -> None:
        """Count findings by severity."""
        counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for result in self.check_results:
            for finding in result.findings:
                sev = finding.severity.lower()
                if sev in counts:
                    counts[sev] += 1
        self.summary = counts
