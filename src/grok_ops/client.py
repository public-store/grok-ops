"""Minimal xAI Grok API client (OpenAI-compatible), standard library only."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

API_URL = "https://api.x.ai/v1/chat/completions"
DEFAULT_MODEL = "grok-4"
ENV_KEY = "XAI_API_KEY"

SYSTEM_PROMPT = (
    "You are a senior site reliability engineer. Given ops log output or an "
    "error message, respond concisely with: 1) the most likely root cause, "
    "2) a severity (critical/high/medium/low), 3) concrete remediation steps "
    "and shell commands. No preamble, no disclaimers."
)


class GrokError(RuntimeError):
    pass


def get_api_key() -> str | None:
    return os.environ.get(ENV_KEY) or None


def build_payload(text: str, model: str = DEFAULT_MODEL) -> dict:
    return {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": text[:24000]},
        ],
        "temperature": 0.2,
    }


def dry_run_summary(text: str, model: str = DEFAULT_MODEL) -> dict:
    """Describe the request that *would* be sent, without any network I/O."""
    payload = build_payload(text, model=model)
    return {
        "dry_run": True,
        "url": API_URL,
        "model": payload["model"],
        "messages": len(payload["messages"]),
        "input_chars": len(text),
        "temperature": payload["temperature"],
        "api_key_present": get_api_key() is not None,
    }


def chat(text: str, model: str = DEFAULT_MODEL, timeout: float = 60.0) -> str:
    """Send log/error text to Grok and return the diagnosis text."""
    key = get_api_key()
    if not key:
        raise GrokError(f"{ENV_KEY} is not set")
    payload = build_payload(text, model=model)
    req = urllib.request.Request(
        API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise GrokError(f"Grok API HTTP {e.code}: {e.reason}") from e
    except urllib.error.URLError as e:
        raise GrokError(f"Grok API unreachable: {e.reason}") from e
    try:
        return data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as e:
        raise GrokError("Unexpected Grok API response shape") from e
