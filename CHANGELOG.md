# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org/).

## [Unreleased]

## [0.3.0] - 2026-12-16

### Added
- `--redact` on every subcommand — IPs, hostnames and secrets (Bearer/Basic
  credentials, `password=`/`api_key=` assignments, xAI/OpenAI/GitHub/AWS
  token shapes, JWTs, URL credentials) are replaced before analysis and
  before anything is sent to the API. The same IP/hostname always maps to
  the same placeholder (`[IP-1]`, `[HOST-1]`) within a run, so repeated
  failures stay distinguishable; secrets become `[REDACTED]`. A stderr
  note reports how many items were redacted.
- `grok-ops triage <directory> [--recursive] [--pattern GLOB] [--offline]
  [--json] [--model ...]` — batch-diagnose a whole directory of logs with
  the offline heuristic engine: files ranked worst-severity first, a
  severity summary, rules firing across several files merged into shared
  findings (via correlate), and binary/unreadable files skipped with a
  reason instead of aborting the batch. With an `XAI_API_KEY` set it also
  asks Grok what to fix first. A missing directory, or no matching files,
  exits 2.

## [0.2.0] - 2026-12-12

### Added
- Streaming / follow mode: `grok-ops diagnose <logfile> -f [--from-start]
  [--poll-interval SECONDS] [--json]` — watches the file like `tail -f` and
  reports each new offline finding as it first appears, deduplicated by rule
  (follow mode is offline-only, no per-line API calls). `--json` emits one
  JSON object per line; truncation/rotation resumes from the new file;
  Ctrl-C stops with a lines/findings summary. stdin and `--dry-run` are
  rejected with exit 2.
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
