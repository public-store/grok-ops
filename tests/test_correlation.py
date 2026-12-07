import json

from grok_ops.cli import main
from grok_ops.correlation import correlate
from grok_ops.heuristics import diagnose_text

OOM_A = "kernel: Out of memory: Killed process 42 (python3)\n"
OOM_B = "app: Out of memory: cannot allocate memory\n"
REFUSED = "connect() failed: Connection refused\n"


def _findings(*texts):
    return {f"log{i}.log": diagnose_text(t) for i, t in enumerate(texts, 1)}


def test_same_rule_across_two_sources_correlates():
    correlations = correlate(_findings(OOM_A, OOM_B))
    assert len(correlations) == 1
    c = correlations[0]
    assert c.rule_id == "oom"
    assert c.severity == "critical"
    assert c.sources == ["log1.log", "log2.log"]
    assert "Out of memory" in c.evidence_by_source["log1.log"][0]


def test_rule_in_one_source_only_does_not_correlate():
    assert correlate(_findings(OOM_A, REFUSED)) == []


def test_unknown_findings_never_correlate():
    assert correlate(_findings("all quiet here\n", "nothing wrong\n")) == []


def test_correlate_cli_text(tmp_path, capsys):
    a = tmp_path / "a.log"
    b = tmp_path / "b.log"
    a.write_text(OOM_A, encoding="utf-8")
    b.write_text(OOM_B, encoding="utf-8")
    rc = main(["correlate", str(a), str(b), "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Out of memory" in out
    assert "Seen in:" in out
    assert str(a) in out and str(b) in out


def test_correlate_cli_json(tmp_path, capsys):
    a = tmp_path / "a.log"
    b = tmp_path / "b.log"
    a.write_text(OOM_A, encoding="utf-8")
    b.write_text(REFUSED + OOM_B, encoding="utf-8")
    rc = main(["correlate", str(a), str(b), "--offline", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["mode"] == "offline"
    assert [c["rule_id"] for c in payload["correlations"]] == ["oom"]
    assert payload["correlations"][0]["sources"] == [str(a), str(b)]


def test_correlate_cli_no_overlap(tmp_path, capsys):
    a = tmp_path / "a.log"
    b = tmp_path / "b.log"
    a.write_text(OOM_A, encoding="utf-8")
    b.write_text(REFUSED, encoding="utf-8")
    rc = main(["correlate", str(a), str(b), "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "No shared findings" in out


def test_correlate_cli_needs_two_files(capsys):
    rc = main(["correlate", "only-one.log", "--offline"])
    assert rc == 2
    assert "at least two" in capsys.readouterr().err


def test_correlate_cli_missing_file(tmp_path, capsys):
    a = tmp_path / "a.log"
    a.write_text(OOM_A, encoding="utf-8")
    rc = main(["correlate", str(a), "/nonexistent/nope.log", "--offline"])
    assert rc == 2
    assert "cannot read" in capsys.readouterr().err
