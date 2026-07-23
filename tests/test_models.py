"""Model provider tests — hermetic (mocked runners, no CLI spawned)."""

from __future__ import annotations

import pytest

from nazgul.models import ClaudeCliClient, CodexCliClient, ModelResponse, SchemaViolation

SCHEMA = {"type": "object", "required": ["vuln_class", "confidence"]}


def claude_wrap(result_text: str) -> str:
    import json
    return json.dumps({"type": "result", "result": result_text})


def test_claude_complete_unwraps_result():
    c = ClaudeCliClient(runner=lambda argv: claude_wrap("hello world"))
    assert c.complete("sys", "user").text == "hello world"

    # argv must invoke print mode (no API key involved)
    captured = {}

    def cap_runner(argv):
        captured["argv"] = argv
        return claude_wrap("x")

    ClaudeCliClient(runner=cap_runner).complete("s", "u")
    assert captured["argv"][0] == "claude" and "-p" in captured["argv"]


def test_claude_complete_json_valid():
    payload = '{"vuln_class": "reentrancy", "confidence": 0.9}'
    c = ClaudeCliClient(runner=lambda argv: claude_wrap(payload))
    r = c.complete_json("sys", "find bugs", SCHEMA)
    assert r.data == {"vuln_class": "reentrancy", "confidence": 0.9}


def test_complete_json_strips_fences():
    fenced = claude_wrap('```json\n{"vuln_class":"x","confidence":1}\n```')
    c = ClaudeCliClient(runner=lambda argv: fenced)
    assert c.complete_json("s", "u", SCHEMA).data["vuln_class"] == "x"


def test_complete_json_retries_then_succeeds():
    seq = iter([claude_wrap("not json"), claude_wrap('{"vuln_class":"a","confidence":0.5}')])
    c = ClaudeCliClient(runner=lambda argv: next(seq))
    assert c.complete_json("s", "u", SCHEMA, retries=1).data["vuln_class"] == "a"


def test_complete_json_raises_after_retries():
    c = ClaudeCliClient(runner=lambda argv: claude_wrap("never json"))
    with pytest.raises(SchemaViolation):
        c.complete_json("s", "u", SCHEMA, retries=1)


def test_codex_plain_output():
    captured = {}

    def runner(argv):
        captured["argv"] = argv
        return '{"vuln_class":"idor","confidence":0.7}\n'

    c = CodexCliClient(model="gpt-x", runner=runner)
    r = c.complete_json("sys", "user", SCHEMA)
    assert r.data["vuln_class"] == "idor"
    assert captured["argv"][:2] == ["codex", "exec"] and "-m" in captured["argv"]
