"""grok-ops command line interface."""
from __future__ import annotations

import argparse
import json
import signal
import sys

from . import __version__, client, collectors
from .collectors import JournalctlError, KubectlError
from .correlation import correlate
from .follow import FollowDiagnoser, follow_lines
from .heuristics import Finding, diagnose_text
from .postmortem import build_postmortem, render_markdown
from .redact import redact_text
from .triage import triage_directory


def _read_input(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    with open(source, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _maybe_redact(text: str, args) -> str:
    """Apply --redact: strip IPs/tokens/hostnames before analysis or API send."""
    if not getattr(args, "redact", False):
        return text
    result = redact_text(text)
    if result.total:
        detail = ", ".join(f"{n} {k}" for k, n in result.counts.items() if n)
        print(f"note: redacted {result.total} item(s) ({detail})", file=sys.stderr)
    return result.text


def _format_text(findings: list[Finding], source_label: str) -> str:
    out = [f"grok-ops diagnosis for {source_label}", "=" * 60]
    for i, f in enumerate(findings, 1):
        out.append(f"[{i}] {f.title}  (severity: {f.severity}, rule: {f.rule_id})")
        out.append(f"    Root cause: {f.root_cause}")
        if f.evidence:
            out.append("    Evidence:")
            out.extend(f"      {line}" for line in f.evidence)
        if f.fixes:
            out.append("    Suggested fixes:")
            out.extend(f"      - {fix}" for fix in f.fixes)
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _format_correlations(correlations, findings_by_source) -> str:
    out = ["grok-ops correlation across "
           f"{len(findings_by_source)} log source(s)", "=" * 60]
    if not correlations:
        out.append("No shared findings: no rule fired in more than one log.")
        out.append("Diagnose the files individually for their own findings.")
        return "\n".join(out) + "\n"
    for i, c in enumerate(correlations, 1):
        out.append(f"[{i}] {c.title}  (severity: {c.severity}, rule: {c.rule_id})")
        out.append(f"    Seen in: {', '.join(c.sources)}")
        out.append(f"    Root cause: {c.root_cause}")
        for source in c.sources:
            out.append(f"    Evidence ({source}):")
            out.extend(f"      {line}" for line in c.evidence_by_source.get(source, []))
        if c.fixes:
            out.append("    Suggested fixes:")
            out.extend(f"      - {fix}" for fix in c.fixes)
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def _run_analysis(text: str, args, source_label: str) -> int:
    text = _maybe_redact(text, args)
    if args.dry_run:
        summary = client.dry_run_summary(text, model=args.model)
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            print("Dry run — no request sent.")
            for k, v in summary.items():
                print(f"  {k}: {v}")
        return 0

    use_offline = args.offline or client.get_api_key() is None
    if use_offline:
        findings = diagnose_text(text)
        if args.json:
            payload = {
                "source": source_label,
                "mode": "offline",
                "model": None,
                "findings": [f.to_dict() for f in findings],
            }
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            if not args.offline:
                print("note: XAI_API_KEY not set, using offline heuristic mode\n", file=sys.stderr)
            sys.stdout.write(_format_text(findings, source_label))
        return 0

    try:
        answer = client.chat(text, model=args.model)
    except client.GrokError as e:
        print(f"error: {e}; falling back to offline mode", file=sys.stderr)
        findings = diagnose_text(text)
        sys.stdout.write(_format_text(findings, source_label))
        return 0
    if args.json:
        print(json.dumps({"source": source_label, "mode": "grok", "model": args.model, "diagnosis": answer}, indent=2, ensure_ascii=False))
    else:
        print(f"Grok diagnosis ({args.model}) for {source_label}:\n")
        print(answer)
    return 0


def _run_follow(args) -> int:
    if args.input == "-":
        print("error: --follow needs a log file path, not stdin", file=sys.stderr)
        return 2
    if args.dry_run:
        print("error: --follow cannot be combined with --dry-run", file=sys.stderr)
        return 2
    if args.poll_interval <= 0:
        print("error: --poll-interval must be positive", file=sys.stderr)
        return 2
    # Follow mode is offline-only: per-line API calls would be slow and noisy.
    if not args.offline and client.get_api_key() is not None:
        print("note: follow mode uses offline heuristics (no per-line API calls)",
              file=sys.stderr)
    diagnoser = FollowDiagnoser()
    # A parent shell may start us with SIGINT ignored; Ctrl-C must still stop us.
    try:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    except (ValueError, OSError):
        pass
    print(f"following {args.input} — new findings as they appear, Ctrl-C to stop",
          file=sys.stderr)
    try:
        for line in follow_lines(args.input, poll_interval=args.poll_interval,
                                 from_start=args.from_start):
            for finding in diagnoser.feed_line(line):
                if getattr(args, "redact", False):
                    finding.evidence = [redact_text(e).text for e in finding.evidence]
                if args.json:
                    print(json.dumps(
                        {"source": args.input, "mode": "offline",
                         "finding": finding.to_dict()},
                        ensure_ascii=False), flush=True)
                else:
                    sys.stdout.write(_format_text([finding], args.input))
                    sys.stdout.flush()
    except OSError as e:
        print(f"error: cannot read {args.input}: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        pass
    print(f"stopped: {diagnoser.lines_seen} line(s) seen, "
          f"{diagnoser.findings_emitted} finding(s) emitted"
          + (f" ({', '.join(diagnoser.seen_rule_ids)})"
             if diagnoser.seen_rule_ids else ""),
          file=sys.stderr)
    return 0


def _run_correlate(args) -> int:
    if len(args.inputs) < 2:
        print("error: correlate needs at least two log files", file=sys.stderr)
        return 2
    findings_by_source: dict[str, list[Finding]] = {}
    for path in args.inputs:
        try:
            text = _read_input(path)
        except OSError as e:
            print(f"error: cannot read {path}: {e}", file=sys.stderr)
            return 2
        findings_by_source[path] = diagnose_text(text)
    correlations = correlate(findings_by_source)

    use_offline = args.offline or client.get_api_key() is None
    if args.json:
        payload: dict = {
            "sources": list(findings_by_source),
            "mode": "offline" if use_offline else "grok",
            "model": None if use_offline else args.model,
            "per_source": {s: [f.to_dict() for f in fs] for s, fs in findings_by_source.items()},
            "correlations": [c.to_dict() for c in correlations],
        }
        if not use_offline and correlations:
            prompt = (
                "Correlated ops findings across several logs (same rule fired "
                "in multiple sources). Give the most likely shared root cause, "
                "severity, and concrete remediation steps:\n"
                + "\n".join(
                    f"- {c.title} ({c.severity}) in {', '.join(c.sources)}: {c.root_cause}"
                    for c in correlations
                )
            )
            try:
                payload["diagnosis"] = client.chat(_maybe_redact(prompt or "No shared findings.", args), model=args.model)
            except client.GrokError as e:
                print(f"error: {e}; falling back to offline mode", file=sys.stderr)
                payload["mode"] = "offline"
                payload["model"] = None
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    sys.stdout.write(_format_correlations(correlations, findings_by_source))
    if not use_offline and correlations:
        prompt = (
            "Correlated ops findings across several logs (same rule fired in "
            "multiple sources). Give the most likely shared root cause, "
            "severity, and concrete remediation steps:\n"
            + "\n".join(
                f"- {c.title} ({c.severity}) in {', '.join(c.sources)}: {c.root_cause}"
                for c in correlations
            )
        )
        try:
            answer = client.chat(_maybe_redact(prompt or "No shared findings.", args), model=args.model)
        except client.GrokError as e:
            print(f"error: {e}; falling back to offline mode", file=sys.stderr)
            return 0
        print(f"Grok correlation ({args.model}):\n")
        print(answer)
    return 0


def _run_postmortem(args) -> int:
    if not args.inputs:
        print("error: postmortem needs at least one log file", file=sys.stderr)
        return 2
    findings_by_source: dict[str, list[Finding]] = {}
    for path in args.inputs:
        try:
            text = _read_input(path)
        except OSError as e:
            print(f"error: cannot read {path}: {e}", file=sys.stderr)
            return 2
        findings_by_source[path] = diagnose_text(text)
    doc = build_postmortem(
        findings_by_source, title=args.title, service=args.service
    )

    use_offline = args.offline or client.get_api_key() is None
    if not use_offline:
        prompt = (
            "Write an incident postmortem from these correlated ops findings. "
            "Cover: what happened, the most likely root cause, impact, and "
            "prevention. Keep it concise and concrete:\n"
            + "\n".join(
                f"- {f.title} ({f.severity}) in {source}: {f.root_cause}"
                for source, findings in findings_by_source.items()
                for f in findings
                if f.rule_id != "unknown"
            )
        )
        try:
            doc.grok_analysis = client.chat(_maybe_redact(prompt, args), model=args.model)
        except client.GrokError as e:
            print(f"error: {e}; falling back to offline mode", file=sys.stderr)

    if args.json:
        payload = doc.to_dict()
        payload["mode"] = "offline" if use_offline else "grok"
        payload["model"] = None if use_offline else args.model
        payload["markdown"] = render_markdown(doc)
        rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        rendered = render_markdown(doc)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(rendered)
        except OSError as e:
            print(f"error: cannot write {args.output}: {e}", file=sys.stderr)
            return 2
        print(f"wrote postmortem to {args.output}")
        return 0
    sys.stdout.write(rendered)
    return 0


def _format_triage(report) -> str:
    counts = ", ".join(f"{n} {sev}" for sev, n in report.severity_counts.items())
    out = [f"grok-ops triage for {report.directory}", "=" * 60,
           f"Scanned {len(report.diagnosed)} file(s), "
           f"{report.files_with_findings} with findings"
           + (f" ({counts})" if counts else "")
           + (f", {len(report.skipped)} skipped" if report.skipped else ""),
           ""]
    for result in report.files:
        if result.error is not None:
            out.append(f"[skipped] {result.path}: {result.error}")
        elif result.real_findings:
            titles = "; ".join(
                f"{f.title} ({f.severity})" for f in result.real_findings)
            out.append(f"[{result.worst_severity}] {result.path}: {titles}")
        else:
            out.append(f"[clean] {result.path}: no known pattern matched")
    if report.correlations:
        out.append("")
        out.append("Shared findings across files:")
        for c in report.correlations:
            out.append(f"  - {c.title} ({c.severity}) in {', '.join(c.sources)}")
    return "\n".join(out).rstrip() + "\n"


def _run_triage(args) -> int:
    try:
        report = triage_directory(
            args.directory, recursive=args.recursive, pattern=args.pattern)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not report.files:
        print(f"error: no files matching {args.pattern!r} in {args.directory}"
              + ("" if args.recursive else " (try --recursive)"),
              file=sys.stderr)
        return 2

    use_offline = args.offline or client.get_api_key() is None
    diagnosis = None
    if not use_offline and report.files_with_findings:
        prompt = (
            "Batch triage of ops logs. Give the most likely shared root "
            "causes, what to fix first, and concrete remediation steps:\n"
            + "\n".join(
                f"- {result.path}: "
                + "; ".join(f"{f.title} ({f.severity}): {f.root_cause}"
                            for f in result.real_findings)
                for result in report.diagnosed if result.real_findings
            )
        )
        try:
            diagnosis = client.chat(_maybe_redact(prompt, args), model=args.model)
        except client.GrokError as e:
            print(f"error: {e}; falling back to offline mode", file=sys.stderr)
            use_offline = True

    if args.json:
        payload = report.to_dict()
        payload["mode"] = "offline" if use_offline else "grok"
        payload["model"] = None if use_offline else args.model
        if diagnosis is not None:
            payload["diagnosis"] = diagnosis
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    sys.stdout.write(_format_triage(report))
    if diagnosis is not None:
        print(f"\nGrok triage ({args.model}):\n")
        print(diagnosis)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="grok-ops", description="Diagnose ops logs and errors with the xAI Grok API (offline mode included).")
    parser.add_argument("--version", action="version", version=f"grok-ops {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (("diagnose", "Diagnose a log file (use - for stdin)"), ("explain", "Explain a single error message")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("input", help="log file path or - for stdin" if name == "diagnose" else "the error message text")
        p.add_argument("--offline", action="store_true", help="force offline heuristic mode")
        p.add_argument("--redact", action="store_true", help="redact IPs, tokens and hostnames before analysis / sending to the API")
        p.add_argument("--dry-run", action="store_true", help="show the request summary without sending it")
        p.add_argument("--json", action="store_true", help="output JSON (JSON Lines with --follow)")
        p.add_argument("--model", default=client.DEFAULT_MODEL, help=f"Grok model (default: {client.DEFAULT_MODEL})")
        if name == "diagnose":
            p.add_argument("-f", "--follow", action="store_true",
                           help="streaming mode: keep watching the file and report each new finding as it appears (offline heuristics)")
            p.add_argument("--from-start", action="store_true",
                           help="with --follow, also diagnose lines already in the file")
            p.add_argument("--poll-interval", type=float, default=0.25,
                           help="with --follow, seconds between checks for new lines (default: 0.25)")

    corr = sub.add_parser("correlate", help="Diagnose several log files and merge findings shared across them")
    corr.add_argument("inputs", nargs="+", help="two or more log file paths")
    corr.add_argument("--offline", action="store_true", help="force offline heuristic mode")
    corr.add_argument("--redact", action="store_true", help="redact IPs, tokens and hostnames before analysis / sending to the API")
    corr.add_argument("--json", action="store_true", help="output JSON")
    corr.add_argument("--model", default=client.DEFAULT_MODEL, help=f"Grok model (default: {client.DEFAULT_MODEL})")

    pm = sub.add_parser("postmortem", help="Generate a Markdown incident postmortem from one or more log files")
    pm.add_argument("inputs", nargs="+", help="one or more log file paths")
    pm.add_argument("--title", default=None, help="postmortem title (default: Postmortem: <service> or Postmortem)")
    pm.add_argument("--service", default=None, help="service name used in the default title")
    pm.add_argument("--output", "-o", default=None, help="write the postmortem to this file instead of stdout")
    pm.add_argument("--offline", action="store_true", help="force offline heuristic mode")
    pm.add_argument("--redact", action="store_true", help="redact IPs, tokens and hostnames before analysis / sending to the API")
    pm.add_argument("--json", action="store_true", help="output JSON")
    pm.add_argument("--model", default=client.DEFAULT_MODEL, help=f"Grok model (default: {client.DEFAULT_MODEL})")

    tr = sub.add_parser("triage", help="Batch-diagnose a whole directory of logs, worst file first")
    tr.add_argument("directory", help="directory containing log files")
    tr.add_argument("-r", "--recursive", action="store_true", help="also scan subdirectories")
    tr.add_argument("--pattern", default="*.log", help="filename glob to match (default: *.log)")
    tr.add_argument("--offline", action="store_true", help="force offline heuristic mode")
    tr.add_argument("--redact", action="store_true", help="redact IPs, tokens and hostnames before analysis / sending to the API")
    tr.add_argument("--json", action="store_true", help="output JSON")
    tr.add_argument("--model", default=client.DEFAULT_MODEL, help=f"Grok model (default: {client.DEFAULT_MODEL})")

    c = sub.add_parser("collect", help="Collect systemd journal or Kubernetes pod logs and diagnose them")
    c.add_argument("--unit", "-u", default=None, help="systemd unit to collect (e.g. nginx)")
    c.add_argument("--pod", default=None, help="Kubernetes pod to collect logs from (uses kubectl logs)")
    c.add_argument("--namespace", default=None, help="Kubernetes namespace for --pod")
    c.add_argument("--container", "-c", default=None, help="container name for --pod")
    c.add_argument("--previous", action="store_true", help="with --pod, fetch the previous (terminated) container's logs")
    c.add_argument("--lines", "-n", type=int, default=200, help="recent lines to fetch (default: 200)")
    c.add_argument("--since", default=None, help="time window, e.g. '1h ago'")
    c.add_argument("--priority", "-p", default=None, help="syslog priority, e.g. err")
    c.add_argument("--offline", action="store_true", help="force offline heuristic mode")
    c.add_argument("--redact", action="store_true", help="redact IPs, tokens and hostnames before analysis / sending to the API")
    c.add_argument("--dry-run", action="store_true", help="show the request summary without sending it")
    c.add_argument("--json", action="store_true", help="output JSON")
    c.add_argument("--model", default=client.DEFAULT_MODEL, help=f"Grok model (default: {client.DEFAULT_MODEL})")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "collect":
        if args.pod:
            try:
                text = collectors.collect_kubectl(
                    pod=args.pod,
                    namespace=args.namespace,
                    container=args.container,
                    lines=args.lines,
                    previous=args.previous,
                )
            except (KubectlError, ValueError) as e:
                print(f"error: cannot collect kubernetes logs: {e}", file=sys.stderr)
                return 2
            label = f"kubectl logs {args.pod}"
            if args.namespace:
                label += f" -n {args.namespace}"
            return _run_analysis(text, args, label)
        try:
            text = collectors.collect_journalctl(
                unit=args.unit, lines=args.lines, since=args.since, priority=args.priority
            )
        except (JournalctlError, ValueError) as e:
            print(f"error: cannot collect journal logs: {e}", file=sys.stderr)
            return 2
        label = f"journalctl -u {args.unit}" if args.unit else "journalctl"
        return _run_analysis(text, args, label)
    if args.command == "correlate":
        return _run_correlate(args)
    if args.command == "postmortem":
        return _run_postmortem(args)
    if args.command == "triage":
        return _run_triage(args)
    if args.command == "diagnose":
        if args.follow:
            return _run_follow(args)
        try:
            text = _read_input(args.input)
        except OSError as e:
            print(f"error: cannot read {args.input}: {e}", file=sys.stderr)
            return 2
        return _run_analysis(text, args, args.input)
    # explain: the argument itself is the text
    return _run_analysis(args.input, args, "explain")


if __name__ == "__main__":
    raise SystemExit(main())
