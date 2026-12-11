# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

### Added
- Three offline heuristic rules (15 total): `kernel-panic` (critical),
  `raid-degraded` (high — md/RAID array degraded or member failed), and
  `k8s-crashloop` (high — CrashLoopBackOff / back-off restarting).
- `grok-ops postmortem <log1> [log2 ...] [--service ...] [--title ...] [--output ...] [--offline] [--json] [--model ...]`
  — incident postmortem generator: Markdown summary, root causes sorted by
  severity (shared findings first via correlate), timeline from the first
  matching evidence lines (leading timestamps extracted), and deduplicated
  action items from each finding's fixes; with an `XAI_API_KEY` set it also
  asks Grok for a narrative analysis section. An unreadable file exits 2.
- `grok-ops correlate <log1> <log2> [...] [--offline] [--json] [--model ...]`
  — multi-log correlation: diagnose several log files with the offline
  heuristic engine and merge any rule that fires in two or more of them
  into one shared finding (worst severity wins, evidence kept per source);
  with an `XAI_API_KEY` set it also asks Grok for a cross-log root-cause
  summary. A rule seen in only one file, and the `unknown` placeholder,
  never correlate. Fewer than two files, or an unreadable file, exits 2.
- `grok-ops collect --pod <name> [--namespace ns] [--container c] [--previous]`
  — collect Kubernetes pod logs via `kubectl logs` and diagnose them directly,
  with the same `--offline` / `--json` / `--dry-run` / `--model` flags.
  `--previous` fetches the terminated container's logs (crash loops).
  Missing kubectl or a failed collection exits with status 2 and a clear
  error instead of an empty diagnosis.
- `grok-ops collect --unit <service> [--lines N] [--since ...] [--priority ...]`
  — collect systemd journal logs via journalctl and diagnose them directly,
  with the same `--offline` / `--json` / `--dry-run` / `--model` flags.
  Missing journalctl or a failed collection exits with status 2 and a clear
  error instead of an empty diagnosis.

## [0.1.0] - 2026-12-05

### Added
- `grok-ops diagnose <logfile|->` — diagnose a log file or stdin.
- `grok-ops explain "<error>"` — explain a single error message.
- xAI Grok API client (`https://api.x.ai/v1/chat/completions`, stdlib only,
  key from `XAI_API_KEY`, default model `grok-4`, `--model` override).
- Offline heuristic engine with 12 rules: OOM, connection refused,
  permission denied, no space left, address already in use, segfault,
  timeout, HTTP 502, HTTP 404, certificate expired, too many open files, DNS.
- `--offline`, `--dry-run` and `--json` flags; automatic offline fallback
  when no API key is present or the API call fails.
- Test suite (pytest), GitHub Actions CI for Python 3.10–3.12, examples.
