"""Optional redaction of IPs, tokens and hostnames before text leaves the box.

Deterministic within one call: the same value always maps to the same
placeholder (``[IP-1]``, ``[HOST-2]`` ...), so a diagnosis can still tell
"the same host failed twice" apart from two different hosts. Secrets are
never numbered or echoed back -- they all become ``[REDACTED]``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Order matters: secrets first (they may contain dots/@ that look like
# hostnames or emails), then IPs, then hostnames.
_SECRET_PATTERNS = [
    # Authorization: Bearer <token> / Basic <base64>
    re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    # key=value / key: value for credential-ish keys (quoted or bare)
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|"
        r"password|passwd|pwd|private[_-]?key)\b(\s*[:=]\s*)"
        r"(\"[^\"]+\"|'[^']+'|[^\s,;]+)"
    ),
    # Well-known token shapes
    re.compile(r"\bxai-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # JWTs
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    # URL credentials: scheme://user:pass@host
    re.compile(r"(://)[^/\s:@]+:[^/\s@]+@"),
]

_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
# Full or ::-compressed IPv6; require at least one "::" or 7 colons so
# times (12:34:56) and MAC-ish fragments are left alone.
_IPV6 = re.compile(
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|::(?:[0-9A-Fa-f]{1,4}:)*[0-9A-Fa-f]{1,4}"
)

_TLDS = (
    "com|net|org|io|co|cn|de|jp|uk|us|info|biz|me|tv|cc|xyz|top|site|"
    "online|cloud|dev|app|ai|local|internal|corp|lan|home|intranet"
)
_HOSTNAME = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:" + _TLDS + r")\b",
    re.IGNORECASE,
)


@dataclass
class RedactionResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())


def redact_text(text: str) -> RedactionResult:
    """Return ``text`` with secrets, IPs and hostnames replaced."""
    counts: dict[str, int] = {"secret": 0, "ip": 0, "hostname": 0}
    seen: dict[str, dict[str, str]] = {"ip": {}, "hostname": {}}

    def placeholder(kind: str, value: str) -> str:
        mapping = seen[kind]
        key = value.lower() if kind == "hostname" else value
        if key not in mapping:
            label = "IP" if kind == "ip" else "HOST"
            mapping[key] = f"[{label}-{len(mapping) + 1}]"
        return mapping[key]

    out = text
    for pattern in _SECRET_PATTERNS:
        def _sub(m: re.Match, _p=pattern) -> str:
            counts["secret"] += 1
            if m.lastindex and m.lastindex >= 2 and _p is _SECRET_PATTERNS[1]:
                return f"{m.group(1)}{m.group(2)}[REDACTED]"
            if m.lastindex and m.group(1).lower() in ("bearer", "basic"):
                return f"{m.group(1)} [REDACTED]"
            if m.lastindex and m.group(1) == "://":
                return "://[REDACTED]@"
            return "[REDACTED]"

        out = pattern.sub(_sub, out)

    def _ip_sub(m: re.Match) -> str:
        counts["ip"] += 1
        return placeholder("ip", m.group(0))

    out = _IPV4.sub(_ip_sub, out)
    out = _IPV6.sub(_ip_sub, out)

    def _host_sub(m: re.Match) -> str:
        counts["hostname"] += 1
        return placeholder("hostname", m.group(0))

    out = _HOSTNAME.sub(_host_sub, out)
    return RedactionResult(text=out, counts=counts)
