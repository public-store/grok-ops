from grok_ops.cli import main
from grok_ops.redact import redact_text


def test_ipv4_consistent_placeholder():
    r = redact_text("connect 10.0.0.5 failed, retry 10.0.0.5, other 192.168.1.1")
    assert "10.0.0.5" not in r.text and "192.168.1.1" not in r.text
    assert r.text.count("[IP-1]") == 2 and "[IP-2]" in r.text
    assert r.counts["ip"] == 3


def test_ipv6_and_times_untouched():
    r = redact_text("at 12:34:56 from 2001:db8::1 and fe80::1 mac aa:bb:cc:dd:ee:ff")
    assert "2001:db8::1" not in r.text and "fe80::1" not in r.text
    assert "12:34:56" in r.text and "aa:bb:cc:dd:ee:ff" in r.text


def test_secrets_redacted():
    text = (
        "Authorization: Bearer abcdef1234567890 "
        "password=hunter2 api_key: \"quoted secret\" "
        "xai-1234567890abcdefghij sk-1234567890abcdefghij "
        "https://admin:p4ss@db.example.com/app"
    )
    r = redact_text(text)
    for leaked in ("abcdef1234567890", "hunter2", "quoted secret",
                   "xai-1234567890abcdefghij", "sk-1234567890abcdefghij",
                   "admin:p4ss"):
        assert leaked not in r.text
    assert r.counts["secret"] >= 6


def test_hostnames_consistent_case_insensitive():
    r = redact_text("WEB-01.Example.COM down, web-01.example.com retry, db.internal ok")
    assert "example.com" not in r.text.lower()
    assert r.text.count("[HOST-1]") == 2 and "[HOST-2]" in r.text


def test_filenames_and_versions_mostly_untouched():
    r = redact_text("loaded nginx.conf and app.log, service started")
    assert "nginx.conf" in r.text and "app.log" in r.text
    assert r.total == 0


def test_cli_diagnose_redact_offline(tmp_path, capsys):
    log = tmp_path / "app.log"
    log.write_text(
        "connect() failed: Connection refused to 10.0.0.5 via api.example.com\n",
        encoding="utf-8",
    )
    assert main(["diagnose", str(log), "--offline", "--redact"]) == 0
    captured = capsys.readouterr()
    assert "10.0.0.5" not in captured.out
    assert "api.example.com" not in captured.out
    assert "[IP-1]" in captured.out
    assert "redacted" in captured.err


def test_cli_without_redact_unchanged(tmp_path, capsys):
    log = tmp_path / "app.log"
    log.write_text(
        "connect() failed: Connection refused to 10.0.0.5\n", encoding="utf-8"
    )
    assert main(["diagnose", str(log), "--offline"]) == 0
    assert "10.0.0.5" in capsys.readouterr().out
