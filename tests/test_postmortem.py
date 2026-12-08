import json

from grok_ops.cli import main
from grok_ops.heuristics import diagnose_text
from grok_ops.postmortem import build_postmortem, render_markdown

OOM = "2026-12-01T03:14:07Z node-3 kernel: Out of memory: Killed process 2841 (python3)\n"
OOM2 = "app: Out of memory: cannot allocate memory\n"
REFUSED = "2026/12/02 11:02:32 [error] connect() failed (111: Connection refused) while connecting to upstream\n"


def _findings(*texts):
    return {f"log{i}.log": diagnose_text(t) for i, t in enumerate(texts, 1)}


def test_worst_severity_and_root_causes_ordered():
    doc = build_postmortem(_findings(OOM, REFUSED))
    assert doc.severity == "critical"
    assert doc.root_causes[0].rule_id == "oom"
    assert doc.root_causes[1].rule_id == "connection-refused"


def test_shared_cause_uses_correlate():
    doc = build_postmortem(_findings(OOM, OOM2))
    assert len(doc.shared_causes) == 1
    assert doc.shared_causes[0].rule_id == "oom"
    assert doc.shared_causes[0].sources == ["log1.log", "log2.log"]


def test_timeline_keeps_timestamps_and_sources():
    doc = build_postmortem(_findings(OOM, REFUSED))
    assert doc.timeline[0]["timestamp"] == "2026-12-01T03:14:07Z"
    assert doc.timeline[0]["source"] == "log1.log"
    assert doc.timeline[1]["timestamp"] == "2026/12/02 11:02:32"
    assert "Out of memory" in doc.timeline[0]["event"]


def test_action_items_deduplicated():
    doc = build_postmortem(_findings(OOM, OOM2))
    assert len(doc.action_items) == len(set(doc.action_items))
    assert doc.action_items  # OOM fixes carried over


def test_unknown_logs_get_info_severity():
    doc = build_postmortem(_findings("all quiet here\n"))
    assert doc.severity == "info"
    assert doc.root_causes == []
    assert "no known failure pattern" in doc.summary.lower()


def test_markdown_render_sections(tmp_path):
    doc = build_postmortem(_findings(OOM, OOM2), service="worker")
    md = render_markdown(doc)
    assert md.startswith("# Postmortem: worker")
    for section in ("## Summary", "## Shared root causes",
                    "## Root causes", "## Timeline", "## Action items"):
        assert section in md


def _write(tmp_path, name, content):
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


def test_postmortem_cli_text(tmp_path, capsys):
    a = _write(tmp_path, "a.log", OOM)
    rc = main(["postmortem", a, "--offline", "--service", "worker"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "# Postmortem: worker" in out
    assert "Out of memory" in out
    assert "2026-12-01T03:14:07Z" in out


def test_postmortem_cli_json(tmp_path, capsys):
    a = _write(tmp_path, "a.log", OOM)
    b = _write(tmp_path, "b.log", OOM2)
    rc = main(["postmortem", a, b, "--offline", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["mode"] == "offline"
    assert payload["severity"] == "critical"
    assert payload["shared_causes"][0]["rule_id"] == "oom"
    assert payload["markdown"].startswith("# Postmortem")


def test_postmortem_cli_output_file(tmp_path, capsys):
    a = _write(tmp_path, "a.log", OOM)
    out_path = tmp_path / "pm.md"
    rc = main(["postmortem", a, "--offline", "--output", str(out_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert f"wrote postmortem to {out_path}" in captured.out
    assert "# Postmortem" in out_path.read_text(encoding="utf-8")


def test_postmortem_cli_missing_file(capsys):
    rc = main(["postmortem", "/nonexistent/nope.log", "--offline"])
    assert rc == 2
    assert "cannot read" in capsys.readouterr().err


def test_postmortem_cli_no_input(capsys):
    import pytest

    with pytest.raises(SystemExit) as exc:
        main(["postmortem", "--offline"])
    assert exc.value.code == 2
