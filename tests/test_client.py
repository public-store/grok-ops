import pytest

from grok_ops import client


def test_build_payload_shape():
    payload = client.build_payload("some log", model="grok-4")
    assert payload["model"] == "grok-4"
    assert payload["messages"][1]["content"] == "some log"
    assert payload["messages"][0]["role"] == "system"


def test_chat_without_key_raises(monkeypatch):
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    with pytest.raises(client.GrokError):
        client.chat("boom")


def test_dry_run_summary(monkeypatch):
    monkeypatch.setenv("XAI_API_KEY", "test-key")
    s = client.dry_run_summary("hello", model="grok-4")
    assert s["url"] == "https://api.x.ai/v1/chat/completions"
    assert s["input_chars"] == 5
    assert s["api_key_present"] is True
