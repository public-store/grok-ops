"""Log collectors: pull logs from system sources into grok-ops.

Only the standard library is used. Each collector returns plain text
that the existing diagnose path can analyse, online or offline.
"""
from __future__ import annotations

import subprocess


class JournalctlError(Exception):
    """journalctl is unavailable, failed, or returned no usable output."""


def collect_journalctl(
    unit: str | None = None,
    lines: int = 200,
    since: str | None = None,
    priority: str | None = None,
    timeout: int = 30,
) -> str:
    """Collect recent journal entries via ``journalctl``.

    Args:
        unit: systemd unit to filter on (``-u``), or None for all units.
        lines: how many recent lines to fetch (``-n``).
        since: time window passed to ``--since`` (e.g. ``"1h ago"``).
        priority: syslog priority filter passed to ``-p`` (e.g. ``"err"``).
        timeout: seconds to wait for journalctl before giving up.
    """
    if lines <= 0:
        raise ValueError("lines must be a positive integer")
    argv = ["journalctl", "--no-pager", "-o", "short-iso", "-n", str(lines)]
    if unit:
        argv += ["-u", unit]
    if since:
        argv += ["--since", since]
    if priority:
        argv += ["-p", priority]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        raise JournalctlError("journalctl is not available on this host") from e
    except subprocess.TimeoutExpired as e:
        raise JournalctlError(f"journalctl timed out after {timeout}s") from e
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip()
        raise JournalctlError(f"journalctl exited with status {proc.returncode}" + (f": {detail}" if detail else ""))
    return proc.stdout


class KubectlError(Exception):
    """kubectl is unavailable, failed, or returned no usable output."""


def collect_kubectl(
    pod: str,
    namespace: str | None = None,
    container: str | None = None,
    lines: int = 200,
    previous: bool = False,
    timeout: int = 30,
) -> str:
    """Collect pod logs via ``kubectl logs``.

    Args:
        pod: pod name (required).
        namespace: Kubernetes namespace (``-n``), or None for the default.
        container: container name (``-c``), or None for a single-container pod.
        lines: how many recent lines to fetch (``--tail``).
        previous: fetch the previous (terminated) container instance
            (``--previous``) — the one you want after a crash loop.
        timeout: seconds to wait for kubectl before giving up.
    """
    if not pod:
        raise ValueError("pod is required")
    if lines <= 0:
        raise ValueError("lines must be a positive integer")
    argv = ["kubectl", "logs", pod, "--tail", str(lines)]
    if namespace:
        argv += ["-n", namespace]
    if container:
        argv += ["-c", container]
    if previous:
        argv += ["--previous"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        raise KubectlError("kubectl is not available on this host") from e
    except subprocess.TimeoutExpired as e:
        raise KubectlError(f"kubectl timed out after {timeout}s") from e
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip()
        raise KubectlError(f"kubectl exited with status {proc.returncode}" + (f": {detail}" if detail else ""))
    return proc.stdout
