"""Batch triage of a directory of logs.

Diagnose every matching file in a directory with the offline heuristic
engine, rank the files worst-first so the log that needs attention is at
the top, and correlate rules that fire across several files into shared
findings. One unreadable or binary file never aborts the batch — it is
reported as skipped, with the reason.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .correlation import Correlation, correlate
from .heuristics import SEVERITY_ORDER, Finding, diagnose_text


@dataclass
class FileResult:
    path: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None  # set when the file was skipped

    @property
    def real_findings(self) -> list[Finding]:
        """Findings excluding the ``unknown`` no-match placeholder."""
        return [f for f in self.findings if f.rule_id != "unknown"]

    @property
    def worst_severity(self) -> str | None:
        if not self.real_findings:
            return None
        return min(
            (f.severity for f in self.real_findings),
            key=lambda s: SEVERITY_ORDER.get(s, 99),
        )

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "error": self.error,
            "worst_severity": self.worst_severity,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class TriageReport:
    directory: str
    files: list[FileResult] = field(default_factory=list)
    correlations: list[Correlation] = field(default_factory=list)

    @property
    def diagnosed(self) -> list[FileResult]:
        return [f for f in self.files if f.error is None]

    @property
    def skipped(self) -> list[FileResult]:
        return [f for f in self.files if f.error is not None]

    @property
    def files_with_findings(self) -> int:
        return sum(1 for f in self.diagnosed if f.real_findings)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for result in self.diagnosed:
            for finding in result.real_findings:
                counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return dict(
            sorted(counts.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 99))
        )

    def to_dict(self) -> dict:
        return {
            "directory": self.directory,
            "files_scanned": len(self.diagnosed),
            "files_skipped": len(self.skipped),
            "files_with_findings": self.files_with_findings,
            "severity_counts": self.severity_counts,
            "files": [f.to_dict() for f in self.files],
            "correlations": [c.to_dict() for c in self.correlations],
        }


def discover_log_files(
    directory: str | Path, recursive: bool = False, pattern: str = "*.log"
) -> list[Path]:
    """Matching regular files in *directory*, sorted by path.

    Raises ValueError when the directory does not exist or is not a
    directory, so the CLI can exit 2 with a clear message.
    """
    root = Path(directory)
    if not root.exists():
        raise ValueError(f"directory does not exist: {directory}")
    if not root.is_dir():
        raise ValueError(f"not a directory: {directory}")
    candidates = root.rglob(pattern) if recursive else root.glob(pattern)
    return sorted(p for p in candidates if p.is_file())


def triage_directory(
    directory: str | Path, recursive: bool = False, pattern: str = "*.log"
) -> TriageReport:
    """Diagnose every matching file; rank worst-first, skipped last."""
    results: list[FileResult] = []
    for path in discover_log_files(directory, recursive=recursive, pattern=pattern):
        try:
            raw = path.read_bytes()
        except OSError as e:
            results.append(FileResult(path=str(path), error=f"cannot read: {e}"))
            continue
        if b"\x00" in raw:
            results.append(FileResult(path=str(path), error="binary file, skipped"))
            continue
        text = raw.decode("utf-8", errors="replace")
        results.append(FileResult(path=str(path), findings=diagnose_text(text)))

    def rank(result: FileResult) -> tuple[int, int, str]:
        if result.error is not None:
            return (100, 0, result.path)
        worst = result.worst_severity
        severity_rank = SEVERITY_ORDER.get(worst, 99) if worst else 99
        return (severity_rank, -len(result.real_findings), result.path)

    results.sort(key=rank)
    correlations = correlate(
        {r.path: r.findings for r in results if r.error is None}
    )
    return TriageReport(
        directory=str(directory), files=results, correlations=correlations
    )
