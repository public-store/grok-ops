# grok-ops

[![CI](https://github.com/public-store/grok-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/public-store/grok-ops/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Diagnose ops logs and errors with the xAI Grok API — and keep working when you have no API key.**

`grok-ops` is a small, dependency-free Python CLI for developers and SREs.
Feed it a log file (or a single error message) and it returns the likely
**root cause**, a **severity**, and **concrete remediation steps and commands**.

- **Online mode** — sends the log to Grok (`https://api.x.ai/v1/chat/completions`,
  OpenAI-compatible) for a full AI diagnosis.
- **Offline mode** — a built-in heuristic rule engine (OOM, disk full,
  connection refused, permission denied, port in use, segfault, timeouts,
  502s, expired certificates, too many open files, DNS failures, …) that
  needs **no key and no network**, so it works in CI, on air-gapped hosts,
  and during an outage — exactly when you need it most.

## Installation

```bash
pip install grok-ops        # once published
# or from source:
git clone https://github.com/public-store/grok-ops.git
cd grok-ops && pip install -e .
```

No runtime dependencies beyond the Python 3.10+ standard library.

## Usage

```bash
export XAI_API_KEY="xai-..."          # optional — omit for offline mode

# Diagnose a log file with Grok
grok-ops diagnose /var/log/nginx/error.log

# Diagnose from stdin
journalctl -u myservice -n 200 --no-pager | grok-ops diagnose -

# Streaming / follow mode: report each new finding as lines are appended
# (offline heuristics, each rule reported once; Ctrl-C stops with a summary)
grok-ops diagnose /var/log/app/app.log -f
grok-ops diagnose /var/log/app/app.log -f --from-start --json   # JSON Lines

# Collect systemd journal logs directly and diagnose them
grok-ops collect --unit myservice --lines 200 --since "1h ago" --offline
grok-ops collect --unit nginx --priority err --offline --json

# Collect Kubernetes pod logs directly and diagnose them
grok-ops collect --pod web-abc --namespace prod --lines 200 --offline
grok-ops collect --pod web-abc --container app --previous --offline --json

# Correlate findings across several logs (same rule in 2+ files = one shared cause)
grok-ops correlate /var/log/nginx/error.log /var/log/app/app.log --offline
grok-ops correlate a.log b.log c.log --offline --json

# Batch-triage a whole directory of logs (worst file first, shared findings merged)
grok-ops triage /var/log/myapp --offline
grok-ops triage /var/log --recursive --pattern '*.log' --offline --json

# Generate a Markdown incident postmortem from one or more logs
grok-ops postmortem /var/log/app/app.log --offline --service worker
grok-ops postmortem a.log b.log --offline --output postmortem.md --json

# Explain a single error
grok-ops explain "connect() failed (111: Connection refused) while connecting to upstream"

# Force offline heuristic mode
grok-ops diagnose examples/oom-killer.log --offline

# Machine-readable output
grok-ops diagnose app.log --offline --json

# Preview the API request without sending it
grok-ops diagnose app.log --dry-run

# Use a different model
grok-ops diagnose app.log --model grok-4-fast

# Redact IPs, tokens and hostnames before analysis / sending to the API
# (same value -> same placeholder, e.g. [IP-1], [HOST-1]; secrets -> [REDACTED])
grok-ops diagnose app.log --redact
```

Example offline output:

```text
grok-ops diagnosis for examples/oom-killer.log
============================================================
[1] Out of memory (OOM)  (severity: critical, rule: oom)
    Root cause: A process exceeded available RAM/swap and the kernel OOM killer (or the allocator) terminated it.
    Evidence:
      ... Out of memory: Killed process 2841 (python3) ...
    Suggested fixes:
      - Check memory usage: `free -h` and `ps aux --sort=-%mem | head`
      ...
```

## Offline mode

Offline mode activates automatically when `XAI_API_KEY` is not set, or
explicitly with `--offline`. It runs 15 curated rules derived from real
production incidents. Findings are sorted by severity and include the
matching log lines as evidence plus copy-pasteable fix commands.

## Roadmap

- [x] v0.1.0 — CLI, Grok client, offline heuristic engine (12 rules), JSON output
- [x] `grok-ops collect` — journalctl collector (`--unit`, `--lines`, `--since`, `--priority`)
- [x] `grok-ops correlate` — multi-log correlation: diagnose several log
  files and merge rules that fire in two or more of them into one shared
  finding, with per-source evidence and worst severity
- [x] `grok-ops postmortem` — incident postmortem generator: Markdown
  summary, root causes (shared findings first), timeline from first
  evidence lines, and deduplicated action items; with an API key it also
  asks Grok for a narrative analysis section
- [x] Streaming / follow mode (`grok-ops diagnose -f`) — watches a log file
  and reports each new offline finding as it first appears (deduplicated by
  rule, `--from-start`, `--json` emits JSON Lines, survives truncation/rotation)
- [x] More rules: kernel panics, RAID/md degraded arrays, Kubernetes CrashLoopBackOff events (15 rules total)
- [x] `grok-ops triage` — batch-diagnose a whole directory of logs
  (`--recursive`, `--pattern`, worst file first, cross-file correlations,
  binary/unreadable files skipped with a reason)
- [x] Optional redaction (`--redact`) of IPs, tokens and hostnames before
  analysis / sending to the API, with consistent placeholders
- [ ] Publish to PyPI

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports with a sample log line
that was misdiagnosed are especially welcome — they become new rules/tests.

## License

MIT — see [LICENSE](LICENSE).
