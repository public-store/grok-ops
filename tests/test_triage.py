import json

import pytest

from grok_ops.cli import main
from grok_ops.triage import discover_log_files, triage_directory

OOM = "kernel: Out of memory: Killed process 42 (python3)\n"
REFUSED = "connect() failed: Connection refused\n"
CLEAN = "service started, all checks passed\n"


def _seed(tmp_path):
    (tmp_path / "clean.log").write_text(CLEAN, encoding="utf-8")
    (tmp_path / "app.log").write_text(REFUSED, encoding="utf-8")
    (tmp_path / "kernel.log").write_text(OOM, encoding="utf-8")
    (tmp_path / "notes.txt").write_text(OOM, encoding="utf-8")


def test_discover_matches_pattern_only(tmp_path):
    _seed(tmp_path)
    names = [p.name for p in discover_log_files(tmp_path)]
    assert names == ["app.log", "clean.log", "kernel.log"]


def test_discover_missing_directory_raises(tmp_path):
    with pytest.raises(ValueError):
        discover_log_files(tmp_path / "nope")
    with pytest.raises(ValueError):
        discover_log_files(__file__)


def test_triage_ranks_worst_first_and_correlates(tmp_path):
    _seed(tmp_path)
    (tmp_path / "worker.log").write_text(OOM, encoding="utf-8")
    report = triage_directory(tmp_path)
    assert [f.path.rsplit("/", 1)[-1] for f in report.files[:2]] == [
        "kernel.log", "worker.log"]
    assert report.files[-1].path.endswith("clean.log")
    assert report.files_with_findings == 3
    assert report.severity_counts == {"critical": 2, "high": 1}
    assert [c.rule_id for c in report.correlations] == ["oom"]


def test_triage_skips_binary_without_aborting(tmp_path):
    _seed(tmp_path)
    (tmp_path / "blob.log").write_bytes(b"\x00\x01binary")
    report = triage_directory(tmp_path)
    assert len(report.skipped) == 1
    assert "binary" in report.skipped[0].error
    assert report.files[-1].error is not None  # skipped sorts last


def test_triage_recursive_and_custom_pattern(tmp_path):
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "deep.log").write_text(OOM, encoding="utf-8")
    (tmp_path / "top.txt").write_text(REFUSED, encoding="utf-8")
    assert triage_directory(tmp_path).files == []
    report = triage_directory(tmp_path, recursive=True)
    assert len(report.files) == 1
    report = triage_directory(tmp_path, pattern="*.txt")
    assert len(report.files) == 1
    assert report.files[0].real_findings[0].rule_id == "connection-refused"


def test_triage_cli_text(tmp_path, capsys):
    _seed(tmp_path)
    rc = main(["triage", str(tmp_path), "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Scanned 3 file(s), 2 with findings (1 critical, 1 high)" in out
    assert "[critical]" in out and "[clean]" in out


def test_triage_cli_json(tmp_path, capsys):
    _seed(tmp_path)
    rc = main(["triage", str(tmp_path), "--offline", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["mode"] == "offline"
    assert payload["files_scanned"] == 3
    assert payload["severity_counts"] == {"critical": 1, "high": 1}


def test_triage_cli_errors_exit_2(tmp_path, capsys):
    assert main(["triage", str(tmp_path / "nope"), "--offline"]) == 2
    assert main(["triage", str(tmp_path), "--offline"]) == 2  # no .log files
    err = capsys.readouterr().err
    assert "does not exist" in err and "no files matching" in err
