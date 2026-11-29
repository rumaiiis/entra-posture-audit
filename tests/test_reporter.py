"""Tests for report generation."""

import json
import os
import tempfile
from datetime import datetime, timezone

from entra_posture_audit.models import AuditReport, CheckResult, Finding, TenantInfo
from entra_posture_audit.reporter import generate_html, generate_json, write_reports


def _sample_report() -> AuditReport:
    report = AuditReport(
        tenant=TenantInfo(
            tenant_id="00000000-0000-0000-0000-000000000001",
            display_name="Test Tenant",
            verified_domains=["test.example"],
        ),
        timestamp=datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc),
        check_results=[
            CheckResult(
                check_name="MFA Coverage",
                passed=False,
                findings=[
                    Finding(
                        check_id="MFA-001",
                        title="Admin without MFA",
                        severity="critical",
                        description="One admin lacks MFA",
                        evidence="admin@test.example",
                        remediation="Enable MFA",
                        cis_benchmark="CIS 1.1.1",
                        iso_27001="A.8.5",
                        nist_csf="PR.AA-01",
                    ),
                ],
            ),
            CheckResult(check_name="Guest Access", passed=True, findings=[]),
        ],
    )
    report.compute_summary()
    return report


def test_html_report_contains_key_elements():
    report = _sample_report()
    html = generate_html(report)
    assert "Test Tenant" in html
    assert "MFA-001" in html
    assert "critical" in html.lower()
    assert "CIS 1.1.1" in html
    assert "Admin without MFA" in html


def test_html_report_escapes_html():
    report = _sample_report()
    report.check_results[0].findings[0].evidence = "<script>alert(1)</script>"
    html = generate_html(report)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_json_report_valid():
    report = _sample_report()
    raw = generate_json(report)
    data = json.loads(raw)
    assert data["tenant"]["display_name"] == "Test Tenant"
    assert len(data["check_results"]) == 2
    assert data["summary"]["critical"] == 1


def test_write_reports_creates_files():
    report = _sample_report()
    with tempfile.TemporaryDirectory() as tmpdir:
        created = write_reports(report, tmpdir, ["html", "json"])
        assert len(created) == 2
        for path in created:
            assert os.path.exists(path)
            assert os.path.getsize(path) > 0


def test_write_reports_html_only():
    report = _sample_report()
    with tempfile.TemporaryDirectory() as tmpdir:
        created = write_reports(report, tmpdir, ["html"])
        assert len(created) == 1
        assert created[0].endswith(".html")
