"""Real `raw_provider` implementations (subprocess). Swapped in for canned
providers once the toolchain is installed.

Import-safe: nothing runs at import time. Each provider shells out only when an
adapter calls it, and in production that call happens inside the executor's
sandbox behind the egress allowlist. The adapter's normalizer is unchanged, so
the same parsing code tests exercise is what runs on real output.
"""

from __future__ import annotations

import json
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

from nazgul.schemas import ToolAction


def slither_provider(action: ToolAction, secrets: dict[str, str]) -> Any:
    """Run `slither <source> --json -` and return parsed JSON.

    Slither exits non-zero when it finds issues; the JSON report is still on
    stdout, so we key off stdout content, not the exit code.
    Expects `action.options["source_path"]`.
    """
    src = action.options.get("source_path")
    if not src:
        raise ValueError("slither_provider requires options.source_path")

    proc = subprocess.run(
        ["slither", src, "--json", "-"],
        capture_output=True, text=True, timeout=300,
    )
    out = (proc.stdout or "").strip()
    if not out:
        raise RuntimeError(
            f"slither produced no JSON (exit {proc.returncode}): {(proc.stderr or '')[:400]}"
        )
    return json.loads(out)


def foundry_fork_provider(action: ToolAction, secrets: dict[str, str]) -> Any:
    """Simulation via Foundry: run a PoC `forge script` that executes the attack
    and writes pre/post balances + invariant results as JSON, then parse it into
    the dict AnvilForkAdapter expects.

    Expects `action.options["foundry_root"]` (a project with script/Exploit.s.sol).
    The script writes artifacts/exploit.json relative to that root.
    """
    root = action.options.get("foundry_root")
    if not root:
        raise ValueError("foundry_fork_provider requires options.foundry_root")
    script = action.options.get("script", "script/Exploit.s.sol:Exploit")
    artifact = Path(root) / "artifacts" / "exploit.json"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    if artifact.exists():
        artifact.unlink()

    proc = subprocess.run(
        ["forge", "script", script],
        cwd=root, capture_output=True, text=True, timeout=600,
    )
    if not artifact.exists():
        raise RuntimeError(
            f"forge script produced no artifact (exit {proc.returncode}): "
            f"{(proc.stderr or proc.stdout or '')[:500]}"
        )
    return json.loads(artifact.read_text())


def _loopback_port() -> int:
    """Reserve a free loopback port for an isolated Anvil process."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def foundry_local_provider(action: ToolAction, secrets: dict[str, str]) -> Any:
    """Run a local Foundry PoC against a short-lived, Paris-era Anvil chain.

    This provider is deliberately local-only. A PoC may include a
    ``contract_address`` in its artifact; when present, post-execution bytecode
    is read from Anvil and recorded as an invariant observation.
    """
    root = action.options.get("foundry_root")
    if not root:
        raise ValueError("foundry_local_provider requires options.foundry_root")
    script = action.options.get("script", "script/Exploit.s.sol:Exploit")
    artifact = Path(root) / "artifacts" / "exploit.json"
    artifact.parent.mkdir(parents=True, exist_ok=True)
    if artifact.exists():
        artifact.unlink()

    port = _loopback_port()
    rpc_url = f"http://127.0.0.1:{port}"
    anvil = subprocess.Popen(
        ["anvil", "--host", "127.0.0.1", "--port", str(port), "--chain-id", "31337", "--hardfork", "paris"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        for _ in range(50):
            ready = subprocess.run(
                ["cast", "block-number", "--rpc-url", rpc_url],
                capture_output=True, text=True, timeout=2,
            )
            if ready.returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("Anvil did not become ready")

        proc = subprocess.run(
            ["forge", "script", script, "--rpc-url", rpc_url, "--broadcast", "--unlocked", "--non-interactive"],
            cwd=root, capture_output=True, text=True, timeout=600,
        )
        if not artifact.exists():
            raise RuntimeError(
                f"forge script produced no artifact (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout or '')[:500]}"
            )
        raw = json.loads(artifact.read_text())
        target = raw.get("contract_address")
        if target:
            code = subprocess.run(
                ["cast", "code", target, "--rpc-url", rpc_url],
                capture_output=True, text=True, timeout=30,
            )
            if code.returncode != 0:
                raise RuntimeError(f"could not read simulated contract code: {code.stderr[:300]}")
            raw.setdefault("invariants", {})["contract_code_exists"] = code.stdout.strip() != "0x"
        return raw
    finally:
        anvil.terminate()
        try:
            anvil.wait(timeout=5)
        except subprocess.TimeoutExpired:
            anvil.kill()
            anvil.wait(timeout=5)
