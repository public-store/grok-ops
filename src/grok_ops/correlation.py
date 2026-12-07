"""Multi-log correlation.

Diagnose several log files with the offline heuristic engine and merge
the results: a rule that fires in two or more sources is one correlated
finding, not N separate ones. The worst severity across sources wins,
and evidence is kept per source so the shared root cause stays traceable
to each log it appeared in.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .heuristics import SEVERITY_ORDER, Finding


@dataclass
class Correlation:
    rule_id: str
    title: str
    severity: str  # worst severity across the sources it appears in
    root_cause: str
    sources: list[str] = field(default_factory=list)
    evidence_by_source: dict[str, list[str]] = field(default_factory=dict)
    fixes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "root_cause": self.root_cause,
            "sources": self.sources,
            "evidence_by_source": self.evidence_by_source,
            "fixes": self.fixes,
        }


def correlate(findings_by_source: dict[str, list[Finding]]) -> list[Correlation]:
    """Merge per-source findings into correlations.

    Only rules present in at least two sources correlate. The
    ``unknown`` placeholder finding (no rule matched) never correlates —
    it is per-file, not a shared root cause.
    """
    grouped: dict[str, list[tuple[str, Finding]]] = {}
    for source, findings in findings_by_source.items():
        seen: set[str] = set()
        for finding in findings:
            if finding.rule_id == "unknown" or finding.rule_id in seen:
                continue
            seen.add(finding.rule_id)
            grouped.setdefault(finding.rule_id, []).append((source, finding))

    correlations: list[Correlation] = []
    for rule_id, hits in grouped.items():
        if len(hits) < 2:
            continue
        first = hits[0][1]
        severity = min(
            (f.severity for _, f in hits),
            key=lambda s: SEVERITY_ORDER.get(s, 99),
        )
        correlations.append(Correlation(
            rule_id=rule_id,
            title=first.title,
            severity=severity,
            root_cause=first.root_cause,
            sources=[source for source, _ in hits],
            evidence_by_source={source: list(f.evidence) for source, f in hits},
            fixes=list(first.fixes),
        ))
    correlations.sort(key=lambda c: SEVERITY_ORDER.get(c.severity, 99))
    return correlations
