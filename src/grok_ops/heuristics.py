"""Offline heuristic diagnosis engine.

Rule-based analysis that works with no API key and no network.
Each rule maps a log pattern to a likely root cause, a severity and
concrete remediation steps / commands.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    root_cause: str
    evidence: list[str] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "root_cause": self.root_cause,
            "evidence": self.evidence,
            "fixes": self.fixes,
        }


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern
    root_cause: str
    fixes: tuple[str, ...]


def _rule(rule_id, title, severity, pattern, root_cause, fixes):
    return Rule(rule_id, title, severity, re.compile(pattern, re.IGNORECASE), root_cause, tuple(fixes))


RULES: list[Rule] = [
    _rule(
        "oom", "Out of memory (OOM)", "critical",
        r"out of memory|oom-killer|oom killed|memoryerror|cannot allocate memory|killed process \d+",
        "A process exceeded available RAM/swap and the kernel OOM killer (or the allocator) terminated it.",
        ["Check memory usage: `free -h` and `ps aux --sort=-%mem | head`",
         "Review OOM events: `dmesg -T | grep -i oom` / `journalctl -k | grep -i oom`",
         "Raise the service memory limit (e.g. systemd `MemoryMax=`, container `--memory`) or add swap",
         "Profile the process for leaks before simply adding RAM"],
    ),
    _rule(
        "connection-refused", "Connection refused", "high",
        r"connection refused|econnrefused|connect\(\) failed.*111",
        "The target host is reachable but nothing is listening on that port, or a firewall is actively rejecting the connection.",
        ["Check the service is up: `systemctl status <service>` / `docker ps`",
         "Check the port is listening: `ss -tlnp | grep <port>`",
         "Verify host/port config and firewall rules: `iptables -L -n`"],
    ),
    _rule(
        "permission-denied", "Permission denied", "medium",
        r"permission denied|eacces|operation not permitted",
        "The process lacks the file, socket or capability permissions required for the operation.",
        ["Inspect ownership/mode: `ls -l <path>` and `namei -l <path>`",
         "Check the user the service runs as: `ps -o user= -p <pid>`",
         "Fix ownership (`chown`) or mode (`chmod`) minimally; check SELinux/AppArmor denials: `ausearch -m avc -ts recent`"],
    ),
    _rule(
        "no-space", "No space left on device", "critical",
        r"no space left on device|enospc|disk quota exceeded",
        "A filesystem or inode table is full, so writes fail even if the application itself is healthy.",
        ["Find the full filesystem: `df -h` and inode usage: `df -i`",
         "Find large consumers: `du -xhd1 / | sort -h`",
         "Rotate/truncate logs: `journalctl --vacuum-size=500M`, clear caches and old releases"],
    ),
    _rule(
        "address-in-use", "Address already in use", "medium",
        r"address already in use|eaddrinuse|bind\(\) failed",
        "Another process already holds the port this service wants to bind.",
        ["Find the holder: `ss -tlnp | grep <port>` or `lsof -i :<port>`",
         "Stop the stale process or change this service's listen port",
         "If it is a leftover of the same service: `systemctl restart <service>`"],
    ),
    _rule(
        "segfault", "Segmentation fault", "critical",
        r"segfault|segmentation fault|signal 11|sigsegv",
        "A native process crashed on an invalid memory access — a bug, corrupted input, or a broken native library/ABI mismatch.",
        ["Get the crash record: `coredumpctl list` / `coredumpctl info <pid>`",
         "Check kernel log: `dmesg -T | grep -i segfault`",
         "Verify binary/library versions match; reproduce with a minimal input and file an upstream bug"],
    ),
    _rule(
        "timeout", "Timeout / deadline exceeded", "high",
        r"timed out|timeout|deadline exceeded|etimedout|i/o timeout",
        "A dependency (network, disk, upstream service or lock) did not respond within the configured timeout.",
        ["Test the dependency directly: `curl -v --max-time 5 <url>` / `nc -vz <host> <port>`",
         "Check latency and packet loss: `ping`, `mtr`, and the upstream's own health",
         "Raise the timeout only after ruling out a genuinely slow/hung dependency"],
    ),
    _rule(
        "http-5xx", "HTTP 502 Bad Gateway", "high",
        r"\b502\b.*bad gateway|bad gateway|upstream prematurely closed|no live upstreams",
        "The reverse proxy cannot get a valid response from its upstream — the backend is down, crashed, or listening elsewhere.",
        ["Check the backend service: `systemctl status <backend>` and its logs",
         "Verify the proxy upstream config matches the backend's real address/port",
         "Test the backend directly: `curl -v http://127.0.0.1:<backend-port>/`"],
    ),
    _rule(
        "http-404", "HTTP 404 Not Found", "low",
        r"\b404\b|not found.*http|http.*404",
        "The requested path does not exist on the server — wrong URL, missing deployment artifact, or a routing mismatch.",
        ["Compare the requested path with deployed files/routes",
         "Check the web server / router config for the expected prefix",
         "Confirm the latest release was actually deployed to this host"],
    ),
    _rule(
        "cert-expired", "TLS certificate expired / invalid", "high",
        r"certificate.*(expired|verify failed|has expired)|ssl.*certificate|cert_has_expired|x509",
        "The TLS certificate is expired or untrusted, so clients refuse the handshake.",
        ["Inspect the live certificate: `echo | openssl s_client -connect <host>:443 -servername <host> 2>/dev/null | openssl x509 -noout -dates`",
         "Renew the certificate (e.g. `certbot renew`) and reload the server",
         "Check system clock skew if the cert looks valid: `timedatectl`"],
    ),
    _rule(
        "too-many-open-files", "Too many open files", "high",
        r"too many open files|emfile|socket: too many open files",
        "The process hit its file-descriptor limit (ulimit / systemd LimitNOFILE), often from leaked connections or sockets.",
        ["Check the limit and usage: `cat /proc/<pid>/limits | grep files`, `ls /proc/<pid>/fd | wc -l`",
         "Raise it: systemd `LimitNOFILE=65535` or `ulimit -n 65535`",
         "Look for descriptor leaks: sockets not closed, watchers not released"],
    ),
    _rule(
        "dns", "DNS resolution failure", "medium",
        r"temporary failure in name resolution|name or service not known|nxdomain|dns.*fail|could not resolve",
        "A hostname could not be resolved — DNS server unreachable, wrong resolver config, or the name does not exist.",
        ["Test resolution: `dig <name>` / `nslookup <name>`",
         "Check resolver config: `cat /etc/resolv.conf`",
         "Verify the record exists and has propagated: `dig <name> @1.1.1.1`"],
    ),
    _rule(
        "kernel-panic", "Kernel panic", "critical",
        r"kernel panic|panic - not syncing|general protection fault|bug: unable to handle kernel",
        "The kernel hit an unrecoverable error (driver bug, hardware fault, or memory corruption) and halted the machine.",
        ["Capture the panic trace: `journalctl -k -b -1 | tail -100` or the pstore/crash dump in `/var/crash`",
         "Note the first line after `Kernel panic - not syncing:` — it names the failing subsystem",
         "Check recent kernel/driver changes and run a memory test (`memtest86+`) if panics repeat",
         "Enable kdump so the next panic leaves a vmcore for analysis"],
    ),
    _rule(
        "raid-degraded", "RAID array degraded / disk failed", "high",
        r"(md\d+|raid).*(degraded|failed|faulty|removed)|degraded.*(md\d+|raid)|array.*degraded",
        "A RAID/md array lost a member disk and is running without redundancy — one more failure means data loss.",
        ["Check array state: `cat /proc/mdstat` and `mdadm --detail /dev/md<N>`",
         "Identify the failed disk: `smartctl -a /dev/<disk>` and `dmesg -T | grep -i -E 'md|ata|scsi'`",
         "Replace the disk, then re-add it: `mdadm --manage /dev/md<N> --add /dev/<new-disk>` and watch the resync in `/proc/mdstat`",
         "Verify backups are current before the rebuild finishes"],
    ),
    _rule(
        "k8s-crashloop", "Kubernetes CrashLoopBackOff", "high",
        r"crashloopbackoff|back-off restarting failed container",
        "A Kubernetes container keeps exiting and kubelet is backing off restarts — the app crashes on startup or a probe kills it.",
        ["Read the crashed container's logs: `kubectl logs <pod> --previous` (or `grok-ops collect --pod <pod> --previous`)",
         "Check exit code and events: `kubectl describe pod <pod>` (OOMKilled=137, config errors, probe failures)",
         "Verify image, command/args, env, secrets/configmaps and resource limits in the pod spec"],
    ),
]


def diagnose_text(text: str, max_evidence_per_finding: int = 3) -> list[Finding]:
    """Run all rules over log text and return findings, worst severity first."""
    lines = text.splitlines()
    findings: list[Finding] = []
    for rule in RULES:
        evidence: list[str] = []
        for line in lines:
            if rule.pattern.search(line):
                stripped = line.strip()
                if stripped and stripped not in evidence:
                    evidence.append(stripped)
                if len(evidence) >= max_evidence_per_finding:
                    break
        if evidence:
            findings.append(Finding(
                rule_id=rule.rule_id, title=rule.title, severity=rule.severity,
                root_cause=rule.root_cause, evidence=evidence, fixes=list(rule.fixes),
            ))
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    if not findings:
        findings.append(Finding(
            rule_id="unknown", title="No known pattern matched", severity="info",
            root_cause="The offline rules did not match this log. Re-run with an xAI API key for a full Grok analysis, or inspect the first error lines manually.",
            evidence=[l.strip() for l in lines if l.strip()][:max_evidence_per_finding],
            fixes=["Re-run without --offline and with XAI_API_KEY set for AI diagnosis",
                   "Search the log for the first ERROR/FATAL line: `grep -n -i -E 'error|fatal|panic' <log>`"],
        ))
    return findings
