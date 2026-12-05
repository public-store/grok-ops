import subprocess

import pytest

from grok_ops.cli import main
from grok_ops.collectors import JournalctlError, KubectlError, collect_journalctl, collect_kubectl

OOM_LOG = "Dec 05 17:00:00 host kernel: Out of memory: Killed process 42 (python3)\n"


class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_collect_journalctl_argv(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return _Proc(stdout=OOM_LOG)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert collect_journalctl(unit="nginx", lines=50, since="1h ago", priority="err") == OOM_LOG
    assert seen["argv"] == [
        "journalctl", "--no-pager", "-o", "short-iso", "-n", "50",
        "-u", "nginx", "--since", "1h ago", "-p", "err",
    ]


def test_collect_journalctl_failure(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: _Proc(returncode=1, stderr="No entries"))
    with pytest.raises(JournalctlError, match="status 1"):
        collect_journalctl(unit="missing-unit")


def test_collect_journalctl_missing_binary(monkeypatch):
    def boom(argv, **kwargs):
        raise FileNotFoundError("journalctl")

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(JournalctlError, match="not available"):
        collect_journalctl()


def test_collect_cli_offline(monkeypatch, capsys):
    monkeypatch.setattr("grok_ops.cli.collectors.collect_journalctl", lambda **kw: OOM_LOG)
    rc = main(["collect", "--unit", "nginx", "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Out of memory" in out
    assert "journalctl -u nginx" in out


def test_collect_cli_error(monkeypatch, capsys):
    def boom(**kwargs):
        raise JournalctlError("journalctl exited with status 1: No entries")

    monkeypatch.setattr("grok_ops.cli.collectors.collect_journalctl", boom)
    rc = main(["collect", "--unit", "missing-unit", "--offline"])
    assert rc == 2
    assert "cannot collect journal logs" in capsys.readouterr().err


def test_collect_kubectl_argv(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return _Proc(stdout=OOM_LOG)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert collect_kubectl(pod="web-abc", namespace="prod", container="app", lines=50, previous=True) == OOM_LOG
    assert seen["argv"] == [
        "kubectl", "logs", "web-abc", "--tail", "50",
        "-n", "prod", "-c", "app", "--previous",
    ]


def test_collect_kubectl_defaults(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        return _Proc(stdout=OOM_LOG)

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert collect_kubectl(pod="web-abc") == OOM_LOG
    assert seen["argv"] == ["kubectl", "logs", "web-abc", "--tail", "200"]


def test_collect_kubectl_requires_pod():
    with pytest.raises(ValueError, match="pod is required"):
        collect_kubectl(pod="")


def test_collect_kubectl_failure(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: _Proc(returncode=1, stderr="pod not found"))
    with pytest.raises(KubectlError, match="status 1"):
        collect_kubectl(pod="missing-pod")


def test_collect_kubectl_missing_binary(monkeypatch):
    def boom(argv, **kwargs):
        raise FileNotFoundError("kubectl")

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(KubectlError, match="not available"):
        collect_kubectl(pod="web-abc")


def test_collect_kubectl_cli_offline(monkeypatch, capsys):
    monkeypatch.setattr("grok_ops.cli.collectors.collect_kubectl", lambda **kw: OOM_LOG)
    rc = main(["collect", "--pod", "web-abc", "--namespace", "prod", "--offline"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Out of memory" in out
    assert "kubectl logs web-abc -n prod" in out


def test_collect_kubectl_cli_error(monkeypatch, capsys):
    def boom(**kwargs):
        raise KubectlError("kubectl exited with status 1: pod not found")

    monkeypatch.setattr("grok_ops.cli.collectors.collect_kubectl", boom)
    rc = main(["collect", "--pod", "missing-pod", "--offline"])
    assert rc == 2
    assert "cannot collect kubernetes logs" in capsys.readouterr().err
