"""Command-line interface for Entra ID posture audit."""

from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone

from entra_posture_audit.checks import ALL_CHECKS
from entra_posture_audit.compliance import enrich_all
from entra_posture_audit.models import AuditReport, TenantInfo
from entra_posture_audit.reporter import write_reports

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def main(argv: list[str] | None = None) -> int:
    """Run the Entra ID posture audit."""
    parser = argparse.ArgumentParser(
        prog="entra-posture-audit",
        description="Read-only Microsoft Entra ID security posture audit",
        epilog=(
            "examples:\n"
            "  entra-posture-audit --mock                        Run with synthetic data\n"
            "  entra-posture-audit --tenant-id <id> --client-id <id>\n"
            "  entra-posture-audit --mock --format html,json -o ./report\n"
            "  entra-posture-audit --mock --severity high        Only high+ findings\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--mock", action="store_true",
        help="Use synthetic tenant data (no Azure auth required)",
    )
    parser.add_argument("--tenant-id", help="Azure tenant ID")
    parser.add_argument("--client-id", help="App registration client ID")
    parser.add_argument(
        "--auth-method", choices=["device-code", "certificate"],
        default="device-code", help="Authentication method (default: device-code)",
    )
    parser.add_argument("--cert-path", help="Certificate file path")
    parser.add_argument("--cert-password", help="Certificate password")
    parser.add_argument(
        "-o", "--output", default="./output",
        help="Output directory (default: ./output)",
    )
    parser.add_argument(
        "--format", default="html,json",
        help="Output formats, comma-separated (default: html,json)",
    )
    parser.add_argument(
        "--severity", default="low",
        choices=["critical", "high", "medium", "low", "info"],
        help="Minimum severity to report (default: low)",
    )
    parser.add_argument(
        "--benchmark", action="store_true",
        help="Score against Microsoft Secure Score categories",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Verbose output",
    )

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s: %(message)s",
    )

    if args.mock:
        from entra_posture_audit.mock_client import MockClient, TENANT_ID, TENANT_NAME, DOMAIN
        client = MockClient()
        tenant = TenantInfo(
            tenant_id=TENANT_ID,
            display_name=TENANT_NAME,
            verified_domains=[DOMAIN],
        )
        print(f"Running in mock mode with synthetic tenant: {TENANT_NAME}")
    else:
        if not args.tenant_id or not args.client_id:
            print("Error: --tenant-id and --client-id required for live audit")
            print("Use --mock for a demo with synthetic data")
            return 1

        from entra_posture_audit.auth import (
            get_graph_token_device_code,
            get_graph_token_certificate,
        )
        from entra_posture_audit.graph_client import GraphClient

        if args.auth_method == "certificate":
            if not args.cert_path:
                print("Error: --cert-path required for certificate auth")
                return 1
            token = get_graph_token_certificate(
                args.tenant_id, args.client_id,
                args.cert_path, args.cert_password,
            )
        else:
            token = get_graph_token_device_code(args.tenant_id, args.client_id)

        client = GraphClient(token)
        org_data = client.get_organization()
        if org_data:
            org = org_data[0]
            tenant = TenantInfo(
                tenant_id=org.get("id", args.tenant_id),
                display_name=org.get("displayName", "Unknown"),
                verified_domains=[
                    d["name"] for d in org.get("verifiedDomains", [])
                ],
            )
        else:
            tenant = TenantInfo(
                tenant_id=args.tenant_id,
                display_name="Unknown",
                verified_domains=[],
            )

    min_severity = SEVERITY_ORDER.get(args.severity, 3)
    report = AuditReport(tenant=tenant, timestamp=datetime.now(timezone.utc))

    print(f"\nRunning {len(ALL_CHECKS)} check categories...\n")

    for check_fn in ALL_CHECKS:
        result = check_fn(client)
        result.findings = [
            f for f in result.findings
            if SEVERITY_ORDER.get(f.severity, 4) <= min_severity
        ]
        enrich_all(result.findings)
        report.check_results.append(result)

        status = "PASS" if result.passed else f"FAIL ({len(result.findings)} findings)"
        print(f"  [{status}] {result.check_name}")

    report.compute_summary()

    total = sum(report.summary.values())
    print(f"\nTotal findings: {total}")
    for sev in ("critical", "high", "medium", "low", "info"):
        count = report.summary.get(sev, 0)
        if count > 0:
            print(f"  {sev.upper()}: {count}")

    if args.benchmark:
        from entra_posture_audit.benchmark import print_benchmark
        print_benchmark(report)

    formats = [f.strip() for f in args.format.split(",")]
    created = write_reports(report, args.output, formats)

    print(f"\nReports written to {args.output}/")
    for path in created:
        print(f"  {path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
