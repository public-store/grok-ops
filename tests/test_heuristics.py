import pytest

from grok_ops.heuristics import diagnose_text

CASES = [
    ("java.lang.OutOfMemoryError: Java heap space", "oom", "critical"),
    ("Out of memory: Killed process 1234 (java)", "oom", "critical"),
    ("curl: (7) Failed to connect: Connection refused", "connection-refused", "high"),
    ("mkdir: cannot create directory: Permission denied", "permission-denied", "medium"),
    ("write failed: No space left on device", "no-space", "critical"),
    ("nginx: [emerg] bind() failed: Address already in use", "address-in-use", "medium"),
    ("kernel: app[123]: segfault at 0 ip 00007f error 4", "segfault", "critical"),
    ("dial tcp 10.0.0.1:443: i/o timeout", "timeout", "high"),
    ("2026/01/01 10:00:00 [error] upstream prematurely closed connection, 502 Bad Gateway", "http-5xx", "high"),
    ("SSL: certificate has expired", "cert-expired", "high"),
    ("accept4: too many open files", "too-many-open-files", "high"),
    ("Temporary failure in name resolution", "dns", "medium"),
    ("Kernel panic - not syncing: Attempted to kill init!", "kernel-panic", "critical"),
    ("md127: raid array degraded, one device failed", "raid-degraded", "high"),
    ("pod/app-7d9f 0/1 CrashLoopBackOff 5 (2m ago) 10m", "k8s-crashloop", "high"),
]


@pytest.mark.parametrize("log_line,rule_id,severity", CASES)
def test_rule_matches(log_line, rule_id, severity):
    findings = diagnose_text(log_line)
    assert findings[0].rule_id == rule_id
    assert findings[0].severity == severity
    assert findings[0].evidence
    assert findings[0].fixes


def test_unknown_log_falls_back():
    findings = diagnose_text("everything is fine, service started")
    assert findings[0].rule_id == "unknown"
    assert findings[0].severity == "info"


def test_multiple_findings_sorted_by_severity():
    text = "Permission denied on /tmp/x\nNo space left on device\n"
    findings = diagnose_text(text)
    ids = [f.rule_id for f in findings]
    assert ids[0] == "no-space"  # critical before medium
    assert "permission-denied" in ids


def test_404_rule():
    findings = diagnose_text("GET /missing HTTP/1.1 404")
    assert any(f.rule_id == "http-404" for f in findings)


def test_generic_degraded_is_not_raid():
    findings = diagnose_text("upstream service degraded, retrying")
    assert all(f.rule_id != "raid-degraded" for f in findings)


def test_finding_to_dict():
    d = diagnose_text("Out of memory")[0].to_dict()
    assert set(d) == {"rule_id", "title", "severity", "root_cause", "evidence", "fixes"}
