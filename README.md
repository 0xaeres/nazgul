<p align="center">
  <img src="docs/assets/nazgul-mark.svg" width="128" alt="Nazgul Wraithring mark">
</p>

<h1 align="center">Nazgul</h1>

<p align="center"><strong>The unseen hunter, under command.</strong></p>

<p align="center">
  A human-governed platform for authorized security assessment and adversary emulation.
</p>

<p align="center">
  <img alt="Status: alpha" src="https://img.shields.io/badge/status-alpha-33E6AE?labelColor=0A0C10">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-4ED8E6?labelColor=0A0C10">
  <img alt="Tests: 103 passing" src="https://img.shields.io/badge/tests-103%20passing-33E6AE?labelColor=0A0C10">
  <img alt="License pending" src="https://img.shields.io/badge/license-pending-F0B045?labelColor=0A0C10">
</p>

> Agents decide what to investigate and propose. Deterministic code decides what may execute.

Nazgul turns a bounded security objective into an evidence-backed operation. It helps an operator map a target, develop and rank attack hypotheses, run approved security tools, verify whether a weakness has real impact, and produce a report that separates observation from proof.

It is not another scanner and it is not an autonomous shell with a safety prompt. Nazgul is an orchestration and governance layer for offensive-security work: capable tools sit behind typed interfaces, explicit scope, capability limits, immutable approvals, impact budgets, isolated execution, and an independent evidence judge.

The project is designed for security researchers, penetration testers, red teams, protocol auditors, and engineering teams who want automation without surrendering control of the engagement.

## Why Nazgul exists

Security teams already have excellent scanners, fuzzers, proxies, exploit frameworks, and analysis engines. The difficult part is turning their output into a disciplined operation:

- deciding which signals are worth investigating;
- choosing the least invasive way to prove impact;
- keeping every action inside the exact authorization boundary;
- correlating results instead of treating one tool as truth;
- stopping when the objective is proven or the blast radius changes; and
- preserving enough evidence to reproduce, review, and remediate the finding.

Nazgul is being built to own that workflow. Existing tools remain the specialists; Nazgul plans, constrains, invokes, measures, judges, and records their work.

## What makes it different

### Human authority is a system boundary

Scope, prohibited outcomes, capability ceilings, approvals, execution grants, and impact budgets are typed data evaluated by deterministic code. Agent output is treated as a proposal, never as authorization.

### Proof outranks tool output

A scanner alert is a lead. Nazgul keeps static or heuristic evidence below `confirmed` until an independent judge can establish measured impact, such as a violated invariant, an observed state change, or a bounded cross-identity access result.

### Powerful tools do not become agent shells

Agents select from approved profiles. They do not receive raw command execution, unrestricted Python, private keys, session secrets, or arbitrary tool flags. The execution plane resolves a signed grant and launches the corresponding adapter.

### Blast radius is measured, not hand-waved

Every state-changing action declares expected impact before it runs. Actual impact is measured afterward and deducted from the operation budget. An overrun creates a safety hold instead of silently continuing.

### The architecture is target-agnostic

Nazgul's operation model is intended to span web applications and APIs, source and software supply chains, cloud and container environments, networks and identity systems, and blockchain protocols. The current public build uses smart-contract analysis as its deepest proving ground because it offers deterministic state, reproducible simulations, and measurable exploit outcomes.

## How an operation works

```mermaid
flowchart LR
    A["Operator objective"] --> B["Scope + authorization envelope"]
    B --> C["Hypotheses + candidate attack paths"]
    C --> D["Deterministic policy and impact checks"]
    D --> E["Isolated tool execution"]
    E --> F["Evidence judge"]
    F --> G{"Objective proven?"}
    G -->|No| H["Gather evidence, replan, or stop"]
    H --> C
    G -->|Yes| I["Cleanup + evidence-backed report"]
```

The operation loop is deliberately asymmetric: reasoning components may expand the set of ideas, but only deterministic components can expand execution state—and even then only within authority the operator already granted.

## Project status

Nazgul is alpha software under active development. The safety kernel and first complete assessment workflow are runnable today; the broader multi-domain platform is the roadmap.

### Implemented now

- A composed `authorize_and_execute()` chokepoint covering scope, prohibited actions, capabilities, immutable action hashes, signed execution grants, idempotency, reconciliation, and audit logging.
- Control-plane and execution-plane separation. Raw secrets, keys, tokens, and unrestricted shells are not exposed to planning agents.
- Authorization envelopes, operation requests, impact budgets, emergency stop, safety holds, target-content tainting, sandbox validation, and egress controls.
- A one-shot assessment pipeline: analyze → hypothesize → simulate when requested → judge → report.
- A bounded operation flow with optional LLM-assisted prioritization. The model has no tool authority and can be disabled with `--no-llm`.
- Normalized findings from Slither and a Mythril symbolic-execution adapter, with a shared vulnerability taxonomy for cross-tool correlation.
- Measured local exploit validation with Foundry and short-lived Anvil chains.
- Independent evidence judging and deterministic executive and technical report validation.
- A labeled vulnerable/patched corpus spanning nine vulnerability classes.

### Current measured coverage

The repository includes vulnerable and patched controls for:

- reentrancy;
- access-control failures;
- arbitrary value transfer;
- unsafe delegate calls;
- unchecked external calls;
- uninitialized state;
- predictable randomness;
- arithmetic errors; and
- denial of service.

All nine classes have Foundry proof-of-concept fixtures that validate impact from chain state. The current corpus gate reports `1.00` recall and `0.00` false-positive rate on these fixtures. Those figures describe this small, intentionally labeled corpus—not performance on arbitrary production code.

### In progress

- Completing Mythril as a second end-to-end analysis signal alongside Slither.
- Hardening detection and false-positive resistance against realistic, non-toy contracts.
- Adding deeper protocol models for vaults, exchanges, lending, staking, and oracle consumers.
- Building multi-step attack graphs, bounded path optimization, access-state handling, and first-class cleanup.
- Adding sealed tool packs for web/API, source and supply chain, network and identity, cloud, Kubernetes and containers, exploit research, and additional blockchain runtimes.

See [PLAN.md](PLAN.md) for the north-star architecture and [HANDOFF.md](HANDOFF.md) for the current engineering state.

## Quick start

Nazgul currently requires Python 3.11 or newer. The runnable assessment workflow also expects the relevant analysis tools to be installed locally:

- [Slither](https://github.com/crytic/slither) for static analysis;
- [Foundry](https://getfoundry.sh/) (`forge`, `cast`, and `anvil`) for measured local proofs; and
- [Mythril](https://github.com/ConsenSysDiligence/mythril) for the optional symbolic-execution adapter.

Create an environment and install Nazgul in editable mode:

```bash
git clone https://github.com/0xaeres/nazgul.git
cd nazgul

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
python -m pip install slither-analyzer

export PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH"
```

If you use `uv`, the equivalent setup is `uv venv .venv` followed by
`uv pip install -e '.[dev]'` and `uv pip install slither-analyzer`.

Run the test suite:

```bash
python -m pytest -q
```

Run the labeled evaluation corpus:

```bash
nazgul eval
```

Assess a contract with static analysis:

```bash
nazgul assess tests/fixtures/evm/VaultVulnerable.sol
```

Add measured exploit validation on an isolated local chain:

```bash
nazgul assess \
  tests/fixtures/foundry/src/VaultVulnerable.sol \
  --poc tests/fixtures/foundry \
  --local-poc
```

Run the bounded operation workflow without an LLM:

```bash
nazgul operate \
  tests/fixtures/foundry/src/VaultVulnerable.sol \
  --poc tests/fixtures/foundry \
  --local-poc \
  --budget-eth 10 \
  --no-llm
```

Use `nazgul --help` or `nazgul <command> --help` for all options.

## Optional model-assisted strategy

The strategist can use an already authenticated Claude or Codex CLI session; Nazgul does not require an API key in its own configuration. Select a provider with `NAZGUL_LLM` or let Nazgul choose an available CLI.

```bash
export NAZGUL_LLM=claude  # or codex
nazgul operate path/to/target.sol --no-llm  # deterministic path
nazgul operate path/to/target.sol           # model-assisted hypotheses
```

Model-generated hypotheses are untrusted input. They cannot change scope, grant capabilities, approve an action, resolve secrets, or bypass the execution chokepoint.

## CLI behavior

| Command | Purpose | Notable exit codes |
| --- | --- | --- |
| `nazgul assess` | Analyze one target and optionally verify a supplied PoC | `0` no confirmed finding, `2` confirmed finding |
| `nazgul eval` | Measure the labeled corpus | `0` gate passed, `3` metric gate failed |
| `nazgul operate` | Run a bounded authorized operation | `0` no confirmed finding, `1` rejected, `2` confirmed finding, `4` safety hold |

Exit code `2` is an expected result when a vulnerability is confirmed, which makes the command useful as a CI security gate without confusing “finding detected” with “tool crashed.”

## Architecture

```text
nazgul/
├── agents/                 reasoning-only strategists
├── evals/                  labeled corpus and quality metrics
├── state/                  append-only event log
├── tools/
│   ├── adapters/           typed tool integrations and normalizers
│   ├── egress.py           destination policy
│   └── sandbox.py          execution isolation policy
├── capability.py           capability ceilings
├── executor.py             authorization and execution chokepoint
├── judge.py                independent evidence classification
├── operation.py            bounded operation workflow
├── pipeline.py             single-target verification loop
├── policy.py               deterministic policy decisions
├── report.py               evidence-backed report assembly
├── schemas.py              authorization and operation contracts
└── taint.py                untrusted target-content tracking
```

The control plane contains objectives, plans, references, and policy state. The execution plane alone resolves credentials and invokes a typed tool profile. A signed `ExecutionGrant` binds approval to the frozen hash of one exact action, preventing a later component from changing the target or parameters after approval.

## Responsible use

Nazgul is for systems you own or have explicit permission to test. Do not use it for unauthorized access, indiscriminate scanning, destructive testing, persistence, credential theft, or evasion.

The software's controls reduce accidental overreach; they do not replace written authorization, a rules-of-engagement document, operator judgment, or applicable law. Live transactions and production-impacting actions are exceptional modes and are intentionally outside the default workflow.

If you discover a vulnerability in Nazgul itself, do not include sensitive exploit details in a public issue. Until a private disclosure channel is published, contact the maintainer directly through the repository owner profile.

## Development

Run the full suite with the toolchain on `PATH`:

```bash
PATH="$PWD/.venv/bin:$HOME/.foundry/bin:$PATH" \
  .venv/bin/python -m pytest -q
```

The live tests execute real Slither and Foundry binaries. Unit tests use injected providers at the adapter boundary so normalization and policy behavior remain deterministic and fast.

Good contributions include:

- new adapters with typed profiles and normalized evidence;
- vulnerable fixtures paired with patched negative controls;
- judge rules that distinguish detection from demonstrated impact;
- sandbox, egress, grant, and reconciliation hardening;
- realistic false-positive cases; and
- documentation that makes authorization and safety behavior easier to audit.

Every new execution capability must pass through the existing authorization chokepoint. Pull requests that give an agent raw shell access, raw tool flags, credentials, or a way to reinterpret scope will not be accepted.

## License

No license file has been committed yet. The repository is source-visible but is **not yet legally open source** until the maintainers select and add a license. Until then, no permission to use, modify, or redistribute the code is granted.

---

<p align="center"><em>Offense, orchestrated. Power, governed.</em></p>
