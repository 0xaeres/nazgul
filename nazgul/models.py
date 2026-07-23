"""LLM provider layer — subscription CLIs, no API key.

nazgul is deterministic today; agents (R2+) need a model. Rather than an API
key, drive the model through an installed subscription CLI:

  - Claude Code:  `claude -p --output-format json --model <m>`
  - Codex:        `codex exec <prompt>`

Both authenticate off the user's existing login. The runner is injectable, so
tests stay hermetic (no nested CLI calls). Structured output uses JSON-mode
prompting + validate-and-retry, so a plain text CLI still yields typed data.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable

Runner = Callable[[list[str]], str]   # argv -> stdout


@dataclass
class ModelResponse:
    text: str
    data: dict | list | None = None


class SchemaViolation(RuntimeError):
    """Model failed to produce schema-conforming JSON after retries."""


def _strip_fences(text: str) -> str:
    t = text.strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[-1] if "\n" in t else t
        if t.endswith("```"):
            t = t[: -3]
        # drop a leading language tag line like ```json
        t = t.strip()
    return t


def _validate(data: Any, schema: dict) -> None:
    if schema.get("type") == "object":
        if not isinstance(data, dict):
            raise SchemaViolation("expected object")
        for key in schema.get("required", []):
            if key not in data:
                raise SchemaViolation(f"missing required key: {key}")
    elif schema.get("type") == "array" and not isinstance(data, list):
        raise SchemaViolation("expected array")


def _default_run(argv: list[str], timeout: int = 180) -> str:
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"{argv[0]} failed (exit {proc.returncode}): {(proc.stderr or '')[:300]}")
    return proc.stdout


class ModelClient(ABC):
    @abstractmethod
    def _raw(self, system: str, user: str, max_tokens: int) -> str: ...

    def complete(self, system: str, user: str, max_tokens: int = 2048) -> ModelResponse:
        return ModelResponse(text=self._raw(system, user, max_tokens))

    def complete_json(
        self, system: str, user: str, schema: dict, *, retries: int = 2, max_tokens: int = 2048
    ) -> ModelResponse:
        instr = (
            system
            + "\nRespond with ONLY a JSON object matching this schema, no prose, no code fences:\n"
            + json.dumps(schema)
        )
        prompt = user
        last = "no output"
        for _ in range(retries + 1):
            raw = self._raw(instr, prompt, max_tokens)
            try:
                data = json.loads(_strip_fences(raw))
                _validate(data, schema)
                return ModelResponse(text=raw, data=data)
            except (json.JSONDecodeError, SchemaViolation) as exc:
                last = str(exc)
                prompt = user + f"\n\nYour previous reply was invalid ({exc}). Return ONLY valid JSON."
        raise SchemaViolation(f"no schema-conforming output after {retries + 1} tries: {last}")


class ClaudeCliClient(ModelClient):
    """Uses the Claude Code CLI in print mode (subscription auth)."""

    def __init__(self, model: str = "claude-sonnet-5", *, runner: Runner | None = None):
        self.model = model
        self._run = runner or _default_run

    def _raw(self, system: str, user: str, max_tokens: int) -> str:
        out = self._run([
            "claude", "-p", user,
            "--output-format", "json",
            "--model", self.model,
            "--append-system-prompt", system,
        ])
        try:
            obj = json.loads(out)
        except json.JSONDecodeError:
            return out
        return obj.get("result", "") if isinstance(obj, dict) else out


class CodexCliClient(ModelClient):
    """Uses the Codex CLI non-interactively (subscription auth)."""

    def __init__(self, model: str | None = None, *, runner: Runner | None = None):
        self.model = model
        self._run = runner or _default_run

    def _raw(self, system: str, user: str, max_tokens: int) -> str:
        argv = ["codex", "exec"]
        if self.model:
            argv += ["-m", self.model]
        argv.append(f"{system}\n\n{user}")
        return self._run(argv).strip()


def default_model_client() -> ModelClient:
    """Pick a backend from NAZGUL_LLM (claude|codex), falling back to whichever
    CLI is installed. No API key is ever required."""
    pref = os.environ.get("NAZGUL_LLM", "claude").lower()
    if pref == "codex" and shutil.which("codex"):
        return CodexCliClient()
    if pref == "claude" and shutil.which("claude"):
        return ClaudeCliClient()
    if shutil.which("claude"):
        return ClaudeCliClient()
    if shutil.which("codex"):
        return CodexCliClient()
    raise RuntimeError("no LLM backend: install the claude or codex CLI, or set NAZGUL_LLM")
