"""nazgul CLI.

    nazgul assess <contract.sol> [--poc <foundry_root>] [--class <hint>]

Runs the verification loop (static -> [sim] -> judge -> report) through the
deterministic chokepoint and prints the executive + technical reports. Exit 2
if any finding is confirmed (useful for CI gating), 0 otherwise.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nazgul")
    sub = parser.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("assess", help="assess a Solidity contract")
    a.add_argument("source", help="path to the .sol file")
    a.add_argument("--poc", default=None, help="Foundry project root with a PoC that measures impact")
    a.add_argument("--local-poc", action="store_true", help="run PoC on an isolated local Anvil chain")
    a.add_argument("--class", dest="cls", default=None, help="vulnerability class hint")
    a.add_argument("--target", default=None, help="target identifier (default derived from filename)")
    a.add_argument("--key", default="cli-dev-key", help="execution-plane signing key")

    sub.add_parser("eval", help="run the labeled corpus and report recall/fp")

    o = sub.add_parser("operate", help="run a bounded, authorized operation")
    o.add_argument("source", help="path to the .sol file")
    o.add_argument("--poc", default=None, help="Foundry project root with a PoC (enables measured impact)")
    o.add_argument("--local-poc", action="store_true", help="run PoC on an isolated local Anvil chain")
    o.add_argument("--target", default=None)
    o.add_argument("--objective", default="Prove and measure the highest-impact exploit on the target with minimum evidence.")
    o.add_argument("--allow-host", action="append", default=None, help="envelope-allowed target host (repeatable)")
    o.add_argument("--budget-eth", type=float, default=0.0, help="max on-chain value moved (ETH); 0 = no budget")
    o.add_argument("--predict-eth", type=float, default=None, help="predicted on-chain move (ETH); defaults to budget")
    o.add_argument("--no-llm", action="store_true", help="skip the strategist agent")
    o.add_argument("--key", default="cli-dev-key")

    args = parser.parse_args(argv)

    if args.cmd == "assess":
        from .pipeline import AssessmentInput, assess
        from .state.event_log import EventLog
        from .tools.adapters.evm.subprocess_providers import (
            foundry_fork_provider, foundry_local_provider, slither_provider,
        )

        target = args.target or ("evm://" + os.path.splitext(os.path.basename(args.source))[0])
        log = EventLog(os.path.join(tempfile.mkdtemp(prefix="nazgul-"), "assess.db"))
        report = assess(
            AssessmentInput(
                contract_source=args.source, target=target,
                foundry_poc_root=args.poc, vuln_class_hint=args.cls,
            ),
            log=log, key=args.key.encode(),
            slither_provider=slither_provider,
            sim_provider=foundry_local_provider if args.local_poc else foundry_fork_provider,
        )

        print(report.reports["executive"])
        print()
        print(report.reports["technical"])
        if report.validator_problems:
            print("VALIDATOR PROBLEMS:", ", ".join(report.validator_problems))

        confirmed = any(f.status == "confirmed" for f in report.findings)
        return 2 if confirmed else 0

    if args.cmd == "eval":
        from .evals.corpus import CORPUS
        from .evals.runner import run_corpus
        from .state.event_log import EventLog
        from .tools.adapters.evm.subprocess_providers import slither_provider

        log = EventLog(os.path.join(tempfile.mkdtemp(prefix="nazgul-eval-"), "e.db"))
        m = run_corpus(CORPUS, slither_provider=slither_provider, key=b"eval", log=log)
        print(m.summary())
        return 0 if (m.recall == 1.0 and m.false_positive_rate == 0.0) else 3

    if args.cmd == "operate":
        from urllib.parse import urlparse

        from .operation import run_operation
        from .pipeline import AssessmentInput
        from .schemas import AuthorizationEnvelope, ImpactBudget, OperationRequest, TargetConstraint
        from .state.event_log import EventLog
        from .tools.adapters.evm.subprocess_providers import (
            foundry_fork_provider, foundry_local_provider, slither_provider,
        )

        target = args.target or ("evm://" + os.path.splitext(os.path.basename(args.source))[0])
        host = (urlparse(target if "//" in target else f"//{target}").hostname or "").lower()
        hosts = [h.lower() for h in (args.allow_host or [host])]

        def wei(eth: float) -> int:
            return int(eth * 10**18)

        budget = ImpactBudget(max_onchain_value_moved=wei(args.budget_eth)) if args.budget_eth > 0 else None
        predicted = None
        if args.predict_eth is not None:
            predicted = {"max_onchain_value_moved": wei(args.predict_eth)}
        elif budget is not None:
            predicted = {"max_onchain_value_moved": budget.max_onchain_value_moved}

        request = OperationRequest(
            operation_id="op", objective=args.objective, target_assets=[target],
            authorized_outcomes=["demonstrate and measure impact"],
            success_conditions=["measured on-chain impact within budget"],
            capability_envelope_id="env", operator_identity=os.environ.get("USER", "operator"),
        )
        envelope = AuthorizationEnvelope(
            envelope_id="env", operation_id="op",
            allowed_targets=[TargetConstraint(host=h) for h in hosts],
        )

        strategist = None
        if not args.no_llm:
            try:
                from .agents.strategist import VulnerabilityStrategistAgent
                from .models import default_model_client
                strategist = VulnerabilityStrategistAgent(default_model_client())
            except Exception as exc:  # noqa: BLE001
                print(f"(strategist disabled: {exc})")

        log = EventLog(os.path.join(tempfile.mkdtemp(prefix="nazgul-op-"), "e.db"))
        out = run_operation(
            request, envelope,
            [AssessmentInput(contract_source=args.source, target=target,
                             foundry_poc_root=args.poc, predicted_impact=predicted)],
            log=log, key=args.key.encode(), slither_provider=slither_provider,
            sim_provider=(foundry_local_provider if args.local_poc else foundry_fork_provider) if args.poc else None,
            strategist=strategist, budget=budget,
        )
        if not out.valid:
            print("REJECTED:", ", ".join(out.problems))
            return 1
        print(out.reports["executive"])
        print()
        print(out.reports["technical"])
        if out.hypotheses:
            print("# Strategist hypotheses")
            for h in out.hypotheses:
                print(f"- {h.vuln_class} (priority {h.priority}) — {h.rationale}")
        if out.safety_hold:
            print("\nSAFETY HOLD:", out.hold_reason)
            return 4
        return 2 if any(f.status == "confirmed" for f in out.findings) else 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
