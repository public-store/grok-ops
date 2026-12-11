import json

from grok_ops.cli import main
from grok_ops.follow import FollowDiagnoser, follow_lines

OOM = "kernel: Out of memory: Killed process 42 (python3)"
DISK = "write failed: No space left on device"


def test_diagnoser_emits_each_rule_once():
    d = FollowDiagnoser()
    assert [f.rule_id for f in d.feed_line(OOM)] == ["oom"]
    assert d.feed_line(OOM) == []  # same rule again: no repeat
    assert [f.rule_id for f in d.feed_line(DISK)] == ["no-space"]
    assert d.feed_line("all quiet here") == []
    assert d.lines_seen == 4
    assert d.findings_emitted == 2
    assert d.seen_rule_ids == ["no-space", "oom"]


def test_follow_lines_from_start(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("first\nsecond\n", encoding="utf-8")
    lines = list(follow_lines(str(p), from_start=True,
                               sleep=lambda _: None, max_polls=1))
    assert lines == ["first", "second"]


def test_follow_lines_skips_existing_by_default(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("old\n", encoding="utf-8")
    lines = list(follow_lines(str(p), sleep=lambda _: None, max_polls=1))
    assert lines == []


def test_follow_lines_picks_up_appends_and_partial_line(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("", encoding="utf-8")
    appended = []

    def fake_sleep(_):
        if not appended:
            with open(p, "a", encoding="utf-8") as fh:
                fh.write("new line\npartial")
            appended.append(True)

    lines = list(follow_lines(str(p), sleep=fake_sleep, max_polls=2))
    assert lines == ["new line", "partial"]


def test_follow_lines_survives_truncation(tmp_path):
    p = tmp_path / "app.log"
    p.write_text("a fairly long original line\n", encoding="utf-8")
    state = {"done": False}

    def fake_sleep(_):
        if not state["done"]:
            p.write_text("fresh\n", encoding="utf-8")  # truncate + rewrite
            state["done"] = True

    lines = list(follow_lines(str(p), from_start=True,
                               sleep=fake_sleep, max_polls=2))
    assert lines == ["a fairly long original line", "fresh"]


def test_cli_follow_from_start_json_lines(tmp_path, capsys, monkeypatch):
    # Bound the follow loop: stop after the existing content is consumed.
    import grok_ops.cli as cli
    real = cli.follow_lines
    monkeypatch.setattr(
        cli, "follow_lines",
        lambda path, **kw: real(path, sleep=lambda _: None, max_polls=1, **kw))
    p = tmp_path / "app.log"
    p.write_text(OOM + "\n" + OOM + "\n" + DISK + "\n", encoding="utf-8")
    rc = main(["diagnose", str(p), "-f", "--from-start", "--offline", "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    payloads = [json.loads(line) for line in captured.out.splitlines()]
    assert [x["finding"]["rule_id"] for x in payloads] == ["oom", "no-space"]
    assert all(x["mode"] == "offline" for x in payloads)
    assert "2 finding(s) emitted" in captured.err


def test_cli_follow_rejects_stdin_and_dry_run(capsys):
    assert main(["diagnose", "-", "-f", "--offline"]) == 2
    assert main(["diagnose", "x.log", "-f", "--dry-run"]) == 2
    assert "error" in capsys.readouterr().err


def test_cli_follow_missing_file(capsys):
    rc = main(["diagnose", "/nonexistent/nope.log", "-f", "--offline"])
    assert rc == 2
    assert "cannot read" in capsys.readouterr().err
