"""Benchmark scoring against Microsoft Secure Score categories."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from entra_posture_audit.models import AuditReport


@dataclass
class BenchmarkCategory:
    name: str
    weight: float
    check_ids: list[str]
    max_score: int = 100


@dataclass
class BenchmarkResult:
    category: str
    score: float
    max_score: float
    finding_count: int
    details: list[str] = field(default_factory=list)

    @property
    def pct(self) -> float:
        return (self.score / self.max_score * 100) if self.max_score > 0 else 0


BENCHMARK_CATEGORIES = [
    BenchmarkCategory(
        name="Identity",
        weight=0.30,
        check_ids=["MFA", "PW", "PIM", "PRIV"],
    ),
    BenchmarkCategory(
        name="Conditional Access",
        weight=0.25,
        check_ids=["CA", "CAGAP"],
    ),
    BenchmarkCategory(
        name="Application Security",
        weight=0.20,
        check_ids=["APP"],
    ),
    BenchmarkCategory(
        name="Guest & External",
        weight=0.15,
        check_ids=["GUEST", "EXT"],
    ),
    BenchmarkCategory(
        name="Privileged Access",
        weight=0.10,
        check_ids=["PRIV", "PIM"],
    ),
]

SEVERITY_PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}


def compute_benchmark(report: AuditReport) -> list[BenchmarkResult]:
    results: list[BenchmarkResult] = []

    for category in BENCHMARK_CATEGORIES:
        matched_findings = []
        for cr in report.check_results:
            for finding in cr.findings:
                prefix = finding.check_id.split("-")[0]
                if prefix in category.check_ids:
                    matched_findings.append(finding)

        total_penalty = sum(
            SEVERITY_PENALTY.get(f.severity.lower(), 0) for f in matched_findings
        )
        score = max(0, category.max_score - total_penalty)

        details = []
        for f in matched_findings:
            details.append(f"[{f.severity.upper()}] {f.title}")

        results.append(BenchmarkResult(
            category=category.name,
            score=score,
            max_score=category.max_score,
            finding_count=len(matched_findings),
            details=details,
        ))

    return results


def compute_overall_score(results: list[BenchmarkResult]) -> float:
    if not results:
        return 0.0

    total_weight = sum(c.weight for c in BENCHMARK_CATEGORIES)
    weighted_sum = 0.0

    for result, category in zip(results, BENCHMARK_CATEGORIES):
        weighted_sum += (result.score / result.max_score) * category.weight * 100

    return weighted_sum / total_weight if total_weight > 0 else 0.0


def print_benchmark(report: AuditReport) -> None:
    results = compute_benchmark(report)
    overall = compute_overall_score(results)

    print()
    print("=" * 60)
    print("  SECURE SCORE BENCHMARK")
    print("=" * 60)
    print(f"  Overall Score: {overall:.0f}/100")
    print()

    for r in results:
        bar_len = int(r.pct / 5)
        bar = "=" * bar_len + "-" * (20 - bar_len)
        print(f"  {r.category:25s} [{bar}] {r.score:.0f}/{r.max_score:.0f} ({r.pct:.0f}%)")
        if r.details:
            for d in r.details[:3]:
                print(f"    {d}")
            if len(r.details) > 3:
                print(f"    ... and {len(r.details) - 3} more")
        print()

    print("=" * 60)
