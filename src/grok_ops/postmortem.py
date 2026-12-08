"""Postmortem generation.

Turn diagnosed logs into a structured incident postmortem (Markdown):
summary, root causes (shared findings first, via correlate), a timeline
built from the first matching evidence lines, and action items derived
from the remediation steps of each finding. Works fully offline on the
heuristic engine; with an API key the CLI also asks Grok for a narrative
analysis section.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .correlation import Correlation, correlate
from .heuristics import SEVERITY_ORDER, Finding

# Leading timestamps in the common log formats: ISO 8601, nginx
# "2026/12/02 11:02:31", syslog "Dec  2 11:02:31".
_TIMESTAMP_RE = re.compile(
    r"^\s*("
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}"
    r"|[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}"
    r")"
)


def _timestamp_of(line: str) -> str | None:
    match = _TIMESTAMP_RE.match(line)
    return match.group(1) if match else None


@dataclass
class Postmortem:
    title: str
    severity: str  # worst severity across all findings
    summary: str
    root_causes: list[Finding] = field(default_factory=list)
    shared_causes: list[Correlation] = field(default_factory=list)
    timeline: list[dict] = field(default_factory=list)
    action_items: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    grok_analysis: str | None = None

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "severity": self.severity,
            "summary": self.summary,
            "root_causes": [f.to_dict() for f in self.root_causes],
            "shared_causes": [c.to_dict() for c in self.shared_causes],
            "timeline": self.timeline,
            "action_items": self.action_items,
            "sources": self.sources,
            "grok_analysis": self.grok_analysis,
        }


def build_postmortem(
    findings_by_source: dict[str, list[Finding]],
    title: str | None = None,
    service: str | None = None,
) -> Postmortem:
    """Assemble a postmortem from per-source heuristic findings."""
    sources = list(findings_by_source)
    all_findings: list[Finding] = [
        f for findings in findings_by_source.values() for f in findings
    ]
    known = [f for f in all_findings if f.rule_id != "unknown"]
    severity = min(
        (f.severity for f in known),
        key=lambda s: SEVERITY_ORDER.get(s, 99),
        default="info",
    )
    root_causes = sorted(
        known, key=lambda f: SEVERITY_ORDER.get(f.severity, 99)
    )
    shared = correlate(findings_by_source)

    timeline: list[dict] = []
    for source, findings in findings_by_source.items():
        for finding in findings:
            if finding.rule_id == "unknown":
                continue
            for line in finding.evidence:
                timeline.append({
                    "timestamp": _timestamp_of(line),
                    "source": source,
                    "rule_id": finding.rule_id,
                    "event": line,
                })
    # Keep log order within each source; timestamped entries first only
    # when a source mixes formats — the file order is the ground truth.
    action_items: list[str] = []
    for finding in root_causes:
        for fix in finding.fixes:
            if fix not in action_items:
                action_items.append(fix)

    if root_causes:
        top = root_causes[0]
        summary = (
            f"{len(sources)} log source(s) analysed; worst severity {severity}. "
            f"Primary cause: {top.title} — {top.root_cause}"
        )
    else:
        summary = (
            f"{len(sources)} log source(s) analysed; no known failure pattern "
            "matched. Inspect the first error lines manually or re-run with "
            "an xAI API key for a full Grok analysis."
        )
    heading = title or (f"Postmortem: {service}" if service else "Postmortem")
    return Postmortem(
        title=heading,
        severity=severity,
        summary=summary,
        root_causes=root_causes,
        shared_causes=shared,
        timeline=timeline,
        action_items=action_items,
        sources=sources,
    )


def render_markdown(doc: Postmortem) -> str:
    """Render a postmortem document as Markdown."""
    out = [f"# {doc.title}", ""]
    out.append(f"**Severity:** {doc.severity}")
    out.append(f"**Sources:** {', '.join(doc.sources)}")
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append(doc.summary)
    out.append("")
    if doc.shared_causes:
        out.append("## Shared root causes (seen in multiple logs)")
        out.append("")
        for c in doc.shared_causes:
            out.append(f"- **{c.title}** (severity: {c.severity}) — seen in {', '.join(c.sources)}")
            out.append(f"  - {c.root_cause}")
        out.append("")
    if doc.root_causes:
        out.append("## Root causes")
        out.append("")
        for i, f in enumerate(doc.root_causes, 1):
            out.append(f"{i}. **{f.title}** (severity: {f.severity}, rule: {f.rule_id})")
            out.append(f"   - {f.root_cause}")
        out.append("")
    if doc.timeline:
        out.append("## Timeline (first occurrences)")
        out.append("")
        for entry in doc.timeline:
            stamp = f"{entry['timestamp']} " if entry["timestamp"] else ""
            out.append(f"- {stamp}`{entry['source']}` {entry['event']}")
        out.append("")
    if doc.action_items:
        out.append("## Action items")
        out.append("")
        for i, item in enumerate(doc.action_items, 1):
            out.append(f"{i}. {item}")
        out.append("")
    if doc.grok_analysis:
        out.append("## Grok analysis")
        out.append("")
        out.append(doc.grok_analysis)
        out.append("")
    return "\n".join(out).rstrip() + "\n"
