"""Calculate weighted identity risk scores from audit findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


RISK_WEIGHTS: dict[str, float] = {
    "privileged_roles": 15.0,
    "mfa": 12.0,
    "conditional_access": 10.0,
    "app_permissions": 10.0,
    "pim": 8.0,
    "password_settings": 7.0,
    "guest_external": 6.0,
    "user_consent": 5.0,
    "stale_accounts": 5.0,
}

SEVERITY_MULTIPLIER: dict[str, float] = {
    "critical": 4.0,
    "high": 3.0,
    "medium": 2.0,
    "low": 1.0,
    "info": 0.5,
}


@dataclass
class CategoryScore:
    category: str = ""
    weight: float = 0.0
    findings_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    raw_score: float = 0.0
    weighted_score: float = 0.0
    max_possible: float = 0.0
    pct_of_max: float = 0.0


@dataclass
class RiskScorecard:
    overall_score: float = 0.0
    max_possible: float = 0.0
    risk_level: str = "low"
    grade: str = "A"
    category_scores: list[CategoryScore] = field(default_factory=list)
    top_risks: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


def calculate_risk_score(
    findings_by_category: dict[str, list[dict[str, Any]]],
    custom_weights: dict[str, float] | None = None,
) -> RiskScorecard:
    """Calculate weighted risk score from categorized audit findings."""
    weights = dict(RISK_WEIGHTS)
    if custom_weights:
        weights.update(custom_weights)

    category_scores: list[CategoryScore] = []
    total_weighted = 0.0
    total_max = 0.0

    for category, findings in findings_by_category.items():
        weight = weights.get(category, 5.0)
        raw = 0.0
        critical_count = 0
        high_count = 0

        for f in findings:
            severity = f.get("severity", "medium").lower()
            multiplier = SEVERITY_MULTIPLIER.get(severity, 1.0)
            raw += multiplier

            if severity == "critical":
                critical_count += 1
            elif severity == "high":
                high_count += 1

        max_possible = weight * SEVERITY_MULTIPLIER["critical"] * max(len(findings), 1)
        weighted = raw * weight
        pct = min((weighted / max_possible) * 100, 100) if max_possible > 0 else 0

        category_scores.append(CategoryScore(
            category=category,
            weight=weight,
            findings_count=len(findings),
            critical_count=critical_count,
            high_count=high_count,
            raw_score=round(raw, 1),
            weighted_score=round(weighted, 1),
            max_possible=round(max_possible, 1),
            pct_of_max=round(pct, 1),
        ))

        total_weighted += weighted
        total_max += max_possible

    overall = (total_weighted / total_max * 100) if total_max > 0 else 0

    if overall >= 70:
        risk_level = "critical"
        grade = "F"
    elif overall >= 50:
        risk_level = "high"
        grade = "D"
    elif overall >= 30:
        risk_level = "medium"
        grade = "C"
    elif overall >= 15:
        risk_level = "low"
        grade = "B"
    else:
        risk_level = "minimal"
        grade = "A"

    category_scores.sort(key=lambda c: c.weighted_score, reverse=True)
    top_risks = [
        f"{c.category}: {c.findings_count} findings ({c.critical_count} critical)"
        for c in category_scores[:5] if c.findings_count > 0
    ]

    recs: list[str] = []
    for c in category_scores:
        if c.critical_count > 0:
            recs.append(f"Address {c.critical_count} critical findings in {c.category}")
        elif c.pct_of_max > 50:
            recs.append(f"Review {c.category} -- risk concentration at {c.pct_of_max:.0f}%")

    return RiskScorecard(
        overall_score=round(overall, 1),
        max_possible=round(total_max, 1),
        risk_level=risk_level,
        grade=grade,
        category_scores=category_scores,
        top_risks=top_risks,
        recommendations=recs[:10],
    )


def format_risk_scorecard(scorecard: RiskScorecard) -> str:
    """Format risk scorecard as terminal text."""
    lines = [
        "Identity Risk Scorecard",
        "=" * 60,
        f"Overall: {scorecard.overall_score:.1f}/100 ({scorecard.risk_level}) Grade: {scorecard.grade}",
        "",
        f"{'Category':<25s} {'Weight':>7s} {'Findings':>9s} {'Critical':>9s} {'Score':>8s}",
        "-" * 65,
    ]

    for c in scorecard.category_scores:
        lines.append(
            f"{c.category:<25s} {c.weight:>7.1f} {c.findings_count:>9d} "
            f"{c.critical_count:>9d} {c.weighted_score:>7.1f}"
        )

    if scorecard.top_risks:
        lines.extend(["", "Top Risks:"])
        for r in scorecard.top_risks:
            lines.append(f"  - {r}")

    if scorecard.recommendations:
        lines.extend(["", "Recommendations:"])
        for r in scorecard.recommendations:
            lines.append(f"  -> {r}")

    return "\n".join(lines)
