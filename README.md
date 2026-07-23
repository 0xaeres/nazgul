# nazgul

Nazgul = human-governed offensive-security platform for authorized assessment and
adversary emulation. Agents can propose, rank, and explain attack paths. Only
deterministic code may authorize or execute anything.

Core rule:

> Agents decide what to investigate and propose. Deterministic code decides what may execute.

## What exists now

Current repo is an EVM-first vertical slice with deterministic authorization,
evidence judging, CLI workflows, eval corpus, and measured-impact PoC support.

- Deterministic trust boundary:
  `Scope -> prohibited actions -> impact budget -> authorization envelope -> capability ceiling -> signed execution grant`
- Control-plane / execution-plane split:
  control plane never holds raw secrets, private keys, or unrestricted shell
  authority; execution requires signed `ExecutionGrant` matching frozen
  `action_hash`
- EVM pipeline:
  Slither for static signals, Foundry/Anvil for measured exploit validation,
  independent judge for confirmation, executive + technical reporting
- Measured exploit classes already covered with live fixture tests:
  reentrancy, access-control, arbitrary-send, delegatecall
- Evaluation corpus:
  vulnerable + patched Solidity fixtures across supported taxonomy classes

As of July 23, 2026:

- `96` tests passing
- eval corpus recall `1.00`
- false-positive rate `0.00`

## Repo layout

- [nazgul](/Users/aeres/Desktop/projects/nazgul/nazgul) Python package
- [tests](/Users/aeres/Desktop/projects/nazgul/tests) unit, integration, live EVM fixture tests
- [PLAN.md](/Users/aeres/Desktop/projects/nazgul/PLAN.md) architecture + phased roadmap
- [HANDOFF.md](/Users/aeres/Desktop/projects/nazgul/HANDOFF.md) current engineering handoff / next work

## Install

Python:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -U pip
python -m pip install -e '.[dev]'
```

Tooling for EVM live PoCs:

- `forge`
- `anvil`
- `cast`
- `slither`

In this workspace they are usually run with:

```bash
PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH"
```

## Common commands

Run full test suite:

```bash
PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH" .venv/bin/python -m pytest -q
```

Run corpus eval:

```bash
PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH" .venv/bin/python -m nazgul.cli eval
```

Assess a Solidity target with static analysis only:

```bash
PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH" .venv/bin/python -m nazgul.cli assess tests/fixtures/evm/VaultVulnerable.sol
```

Assess with Foundry PoC on isolated local Anvil:

```bash
PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH" .venv/bin/python -m nazgul.cli assess \
  tests/fixtures/foundry-access-control/src/SuicidalVault.sol \
  --poc tests/fixtures/foundry-access-control \
  --local-poc
```

Run bounded operation flow:

```bash
PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH" .venv/bin/python -m nazgul.cli operate \
  tests/fixtures/evm/VaultVulnerable.sol \
  --poc tests/fixtures/foundry
```

## Safety model

Nazgul is built for authorized use only.

- vague operation requests are rejected
- target-controlled content is never authoritative for policy decisions
- execution requires immutable approval context and signed grants
- measured impact must fit budget before execution
- budget overruns trigger safety hold, not silent continuation
- on-chain live transaction mode is treated as exceptional, not default

## Status

Implemented:

- typed policy + authorization schemas
- append-only event log and execution reconciliation primitives
- deterministic executor + capability enforcement
- EVM static adapter and simulation adapters
- strategist, judge, reporting, operation flow, eval harness
- local-fresh-chain PoC mode for measured exploit confirmation

Next:

- expand measured-impact coverage across remaining EVM taxonomy classes
- deepen operation workflows behind same trust boundary
- continue toward broader roadmap in [PLAN.md](/Users/aeres/Desktop/projects/nazgul/PLAN.md)
