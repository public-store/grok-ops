import io
import json
import sys

from grok_ops.cli import main

OOM_LOG = "kernel: Out of memory: Killed process 42 (python3)\n"


def _write(tmp_path, content=OOM_LOG):
    p = tmp_path / "app.log"
    p.write_text(content, encoding="utf-8")
    return str(p)


def test_diagnose_offline_text(tmp_path, capsys):
    rc = main(["diagnose", _write(tmp_path), "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Out of memory" in out
    assert "severity: critical" in out


def test_diagnose_json(tmp_path, capsys):
    rc = main(["diagnose", _write(tmp_path), "--offline", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["mode"] == "offline"
    assert payload["findings"][0]["rule_id"] == "oom"


def test_diagnose_stdin(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("No space left on device\n"))
    rc = main(["diagnose", "-", "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "No space left" in out


def test_diagnose_missing_file(capsys):
    rc = main(["diagnose", "/nonexistent/nope.log", "--offline"])
    assert rc == 2
    assert "cannot read" in capsys.readouterr().err


def test_explain_offline(capsys):
    rc = main(["explain", "connect() failed: Connection refused", "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Connection refused" in out


def test_explain_json(capsys):
    rc = main(["explain", "Address already in use", "--offline", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["rule_id"] == "address-in-use"


def test_dry_run_does_not_need_key(monkeypatch, capsys):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    rc = main(["explain", "boom", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Dry run" in out
    assert "grok-4" in out


def test_no_key_auto_offline(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    rc = main(["diagnose", _write(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert "offline" in captured.err
    assert "Out of memory" in captured.out


def test_model_override_dry_run(capsys):
    rc = main(["explain", "boom", "--dry-run", "--model", "grok-4-fast", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["model"] == "grok-4-fast"
    assert payload["dry_run"] is True
