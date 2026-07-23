# nazgul — resume prompt

Paste this into a new session to continue. Project: `/Users/aeres/Desktop/projects/nazgul/`.

## What nazgul is

A human-governed, authorized-only offensive-security assessment platform. Governing principle, non-negotiable: **agents decide what to investigate and propose; deterministic code decides what may execute.** Full target architecture is frozen in the approved plan at `~/.claude/plans/you-are-an-autonomous-sparkling-seal.md` (v6) — read it for the complete design (operation layer, tool packs, multi-target roadmap, all invariants). Build approach is **incremental**: EVM-first vertical slice, proven end-to-end on real tools before adding scope.

## What's built and verified (103 tests green, real tools, nothing mocked in the live path)

**R0 — deterministic safety kernel** (`nazgul/schemas.py`, `nazgul/policy.py`, `nazgul/capability.py`, `nazgul/executor.py`, `nazgul/state/event_log.py`, `nazgul/tools/{sandbox,egress}.py`, `nazgul/taint.py`):
- One composed chokepoint `authorize_and_execute()` — every tool call goes through: scope check → prohibited/capability gate → approval binding (immutable `action_hash`) → signed `ExecutionGrant` verify → idempotency/reconciliation → sandboxed execute → audit log.
- Invariants INV-1 through INV-26 implemented and tested (scope enforcement, approval integrity, capability ceilings, prohibited actions, idempotency, audit authority, secret isolation, evidence provenance, concurrency, emergency stop, envelope containment, impact budget, cleanup, OAST isolation, target-content non-authority via `TaintedValue`, control/execution plane separation).
- Emergency stop, egress allowlist (blocks cloud metadata/link-local, requires explicit CIDR/loopback allow), sandbox spec validator (no docker socket, no host creds, read-only root, timeouts).

**R1 — EVM vertical, real tools installed and working:**
- Slither 0.11.5 + solc 0.8.20 (in `.venv`), Foundry 1.7.1 (`~/.foundry/bin`) — all installed, not stubbed.
- `nazgul/tools/adapters/evm/` — `SlitherAdapter` (static), `EvmSimAdapter` (Foundry-driven simulation, measures real balance deltas + invariant results), typed profiles (no raw flags/shell ever reach an agent), `subprocess_providers.py` (real subprocess calls, including short-lived isolated Anvil for local PoCs), canned-provider variants for hermetic unit tests.
- `nazgul/judge.py` — `EvidenceJudge`: static analysis alone caps at `likely`; `confirmed` requires **measured** on-chain impact (invariant broken + attacker profit > 0 on a Foundry-simulated exploit). Independent of the proposer — this is deliberate, not lazy.
- `nazgul/report.py` — Finding assembly, technical/executive report rendering, deterministic validator (blocks reports with missing evidence, missing remediation, secret leaks).
- `nazgul/pipeline.py` — `assess()`: the composed verification loop (static → optional Foundry sim → judge → report), all through the R0 chokepoint.
- `nazgul/evm_taxonomy.py` — Slither detector → vuln-class map, **grounded in real `slither --list-detectors` output** (not guessed), covering ~60 detectors across 12 classes.

**Breadth eval corpus** (`nazgul/evals/`, fixtures in `tests/fixtures/evm/corpus/`):
- 9 vulnerability classes, each with a vulnerable + patched (negative control) Solidity fixture: reentrancy, access-control, arbitrary-send, delegatecall, unchecked-call, uninitialized, bad-randomness, arithmetic, dos.
- **Strict false-positive metric**: any medium+ Slither finding on a patched control counts as a false positive (not just "wrong class").
- Current result: **recall 1.00, false-positive rate 0.00** across all 9 classes. Two real bugs were caught and fixed by this corpus: an idempotency-key collision that replayed stale results, and a taxonomy split-brain between the pipeline's class-derivation and the judge's class-matching.
- **All nine corpus classes now reach `confirmed` via measured impact** (each PoC is a Foundry project under `tests/fixtures/foundry-<class>/`, routed through the chokepoint; live tests in `tests/test_evm_confirmed_live.py`):
  - reentrancy — vault drained, solvency invariant broken.
  - access-control — real Paris-era `selfdestruct`, verified by post-run empty bytecode (isolated Anvil, `--local-poc`).
  - arbitrary-send — unauthorized 5 ETH drain.
  - delegatecall — slot-0 owner takeover + 5 ETH drain.
  - unchecked-call — unchecked `send` clears credit while funds stay stuck (broken `refund_consistent` + 5 ETH loss).
  - uninitialized — uninitialized `treasury` (zero addr) burns 5 ETH to address(0) (broken `treasury_initialized`).
  - bad-randomness — attacker predicts block-derived winner same-tx and drains pot (broken `randomness_unpredictable`, profit 5 ETH).
  - arithmetic — divide-before-multiply truncates a sole staker's 2 ETH payout to 0 (broken `payout_exact`).
  - dos — locked-ether: 5 ETH deposited, `withdraw()` probe fails (broken `funds_recoverable`).
- Judge confirmation rule (refined, still strict): a security invariant measured **false from post-exploit chain state** (via a PoC) is confirmation on its own — destruction/lock/takeover have no attacker profit but are unambiguous. Value moved *without* a stated+violated invariant is only `likely`. Static analysis never reaches the confirm path. Adapter honors a PoC's directly-measured `protocol_loss`/`attacker_profit`, else derives from balance deltas.

**R2 — operation layer, first slice:**
- `nazgul/schemas.py` — `OperationRequest` (rejects vague objectives like "hack everything"), `AuthorizationEnvelope` (bounds what capabilities/targets/hosts an operation may touch; enforced in the gate chain, not just checked-and-logged).
- `nazgul/operation.py` — `run_operation()`: validates the request, enforces the envelope per-action, aggregates findings across targets, wires in the strategist agent, and enforces `ImpactBudget` — predicts impact pre-execution, fits it against remaining budget, measures actual impact post-execution, deducts, and triggers a **safety hold** (operation pauses, emergency-stop event logged) if actual impact exceeds prediction. Verified live: an under-predicted budget genuinely halts the operation.
- `nazgul/models.py` — LLM provider layer with **no API key**: `ClaudeCliClient` and `CodexCliClient` shell out to the user's already-authenticated `claude -p` / `codex exec` CLIs (subscription auth). `default_model_client()` auto-selects based on `NAZGUL_LLM` env var or whichever CLI is installed.
- `nazgul/agents/strategist.py` — `VulnerabilityStrategistAgent`, the first real LLM-backed agent. Takes static findings, proposes ranked vulnerability hypotheses via the model. **No tool access, cannot change scope, output is non-authoritative** — even a hypothesis engineered by adversarial contract-comment injection can at most produce a proposal that still has to clear the full R0 gate chain to execute anything.

**CLI** (`nazgul/cli.py`, entry point `nazgul` via pyproject):
- `nazgul assess <contract.sol> [--poc <foundry_dir>] [--class <hint>]` — one-shot assessment.
- `nazgul eval` — runs the breadth corpus, prints recall/FP, exit code reflects pass/fail.
- `nazgul operate <contract.sol> --poc <dir> --budget-eth N [--no-llm]` — full bounded operation with envelope, impact budget, and (optionally) the strategist agent.

## Environment specifics (don't rediscover these)

- Python 3.14 via `uv venv .venv` inside `nazgul/`. Install: `uv pip install -e .`.
- Run tests: `cd nazgul && PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH" .venv/bin/python -m pytest -q` — the PATH prefix is required so the real Slither/Foundry binaries resolve; without it, live tests silently no-op or fail oddly.
- Foundry lives at `~/.foundry/bin` (forge, cast, anvil), not in the venv.
- Bash execution in this environment has occasionally been blocked/flaky by an auto-mode safety classifier reacting to the offensive-security framing of the project. If a command is denied for that reason, it is not about the specific command — retry once, and if it persists, surface it plainly to the user rather than routing around it.
- Memory file `~/.claude/projects/-Users-aeres-Desktop-projects/memory/nazgul-project.md` has a running summary; check it and the plan doc before re-deriving architecture decisions.

## Where to pick up

The user chose to prioritize **EVM depth over breadth** before moving to R3 (Solana) or expanding R2 (multi-step attack chains, OperationDirector, AttackPathOptimizer). The stated goal: "make sure we have that mastery in EVM" before diversifying.

Confirmed-impact PoCs are **done for all nine corpus classes** (above). Current task: **add a second real EVM analysis tool** per the plan's `nazgul-evm` pack — Mythril (symbolic execution) or Echidna/Medusa (fuzzing). Wire it as a new adapter alongside `SlitherAdapter` (same `raw_provider` seam + a normalizer producing typed findings), feed its output into the same hypothesis/judge flow, correlate overlapping findings with Slither (don't treat one as authoritative), and extend the eval corpus so the new tool's detections are measured too. This is what turns "one tool, well-integrated" into genuine breadth of technique.

After that: harden false-positive resistance on non-toy/realistic contracts (the current fixtures are minimal by design — good for signal, not representative of real complexity), add remaining classes from the taxonomy (oracle, upgradeability, storage-corruption, signature) with their own confirmed-impact PoCs, and only then move to R3 (Solana) or deepen R2 (OperationDirector with enumerated decisions, AttackPathOptimizer with beam search, AccessState/session handling, CleanupLedger) per the frozen plan's sequencing.

Do not weaken the R0 chokepoint or the governing principle to make any of this faster. Every new capability earns its way in through the same gate everything else does.
