"""grok-ops command line interface."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__, client, collectors
from .collectors import JournalctlError, KubectlError
from .heuristics import Finding, diagnose_text


def _read_input(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    with open(source, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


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


def _run_analysis(text: str, args, source_label: str) -> int:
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="grok-ops", description="Diagnose ops logs and errors with the xAI Grok API (offline mode included).")
    parser.add_argument("--version", action="version", version=f"grok-ops {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in (("diagnose", "Diagnose a log file (use - for stdin)"), ("explain", "Explain a single error message")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("input", help="log file path or - for stdin" if name == "diagnose" else "the error message text")
        p.add_argument("--offline", action="store_true", help="force offline heuristic mode")
        p.add_argument("--dry-run", action="store_true", help="show the request summary without sending it")
        p.add_argument("--json", action="store_true", help="output JSON")
        p.add_argument("--model", default=client.DEFAULT_MODEL, help=f"Grok model (default: {client.DEFAULT_MODEL})")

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
    if args.command == "diagnose":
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
