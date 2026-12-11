"""Streaming / follow mode: diagnose log lines as they are appended.

Follow mode is offline-only by design: sending every appended line to the
Grok API would be slow, costly, and noisy. Instead each new line is run
through the heuristic rules and a finding is emitted the first time a rule
fires, so a long-running ``diagnose -f`` reports each distinct problem
once, as it first appears.
"""
from __future__ import annotations

import os
import time
from typing import Callable, Iterator

from .heuristics import RULES, Finding


class FollowDiagnoser:
    """Incremental diagnoser: feed lines, get findings for newly-seen rules."""

    def __init__(self) -> None:
        self._seen: set[str] = set()
        self.lines_seen = 0
        self.findings_emitted = 0

    def feed_line(self, line: str) -> list[Finding]:
        self.lines_seen += 1
        stripped = line.strip()
        if not stripped:
            return []
        findings: list[Finding] = []
        for rule in RULES:
            if rule.rule_id in self._seen:
                continue
            if rule.pattern.search(line):
                self._seen.add(rule.rule_id)
                self.findings_emitted += 1
                findings.append(Finding(
                    rule_id=rule.rule_id, title=rule.title,
                    severity=rule.severity, root_cause=rule.root_cause,
                    evidence=[stripped], fixes=list(rule.fixes),
                ))
        return findings

    @property
    def seen_rule_ids(self) -> list[str]:
        return sorted(self._seen)


def follow_lines(
    path: str,
    poll_interval: float = 0.25,
    from_start: bool = False,
    sleep: Callable[[float], None] = time.sleep,
    max_polls: int | None = None,
) -> Iterator[str]:
    """Yield lines appended to ``path`` (like ``tail -f``).

    Starts at end-of-file unless ``from_start``. Survives truncation and
    rotation: if the file shrinks or is replaced (inode change), reading
    resumes from the start of the new file. ``max_polls`` bounds the number
    of idle polls before returning (used by tests; None = follow forever).
    """
    fh = open(path, "r", encoding="utf-8", errors="replace")
    try:
        inode = os.fstat(fh.fileno()).st_ino
        if not from_start:
            fh.seek(0, os.SEEK_END)
        buffer = ""
        idle_polls = 0
        while True:
            chunk = fh.read()
            if chunk:
                idle_polls = 0
                buffer += chunk
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    yield line
                continue
            # No new data: check for truncation / rotation before sleeping.
            try:
                st = os.stat(path)
            except OSError:
                st = None
            if st is not None and (st.st_ino != inode or st.st_size < fh.tell()):
                fh.close()
                fh = open(path, "r", encoding="utf-8", errors="replace")
                inode = os.fstat(fh.fileno()).st_ino
                buffer = ""
                continue
            idle_polls += 1
            if max_polls is not None and idle_polls > max_polls:
                if buffer:
                    yield buffer
                return
            sleep(poll_interval)
    finally:
        fh.close()
