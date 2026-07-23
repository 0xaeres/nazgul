"""Corpus runner: run the static assessment over each labeled case and score
detection recall + false-positive rate."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from ..pipeline import AssessmentInput, assess
from ..state.event_log import EventLog
from ..tools.adapters.evm.adapters import RawProvider
from .corpus import Case


@dataclass
class CaseResult:
    path: str
    label: str
    expected_class: str
    detected: list[str]
    hit: bool


@dataclass
class Metrics:
    recall: float
    false_positive_rate: float
    true_positives: int
    false_positives: int
    n_vulnerable: int
    n_patched: int
    cases: list[CaseResult] = field(default_factory=list)

    def summary(self) -> str:
        lines = [
            f"recall={self.recall:.2f}  fp_rate={self.false_positive_rate:.2f}  "
            f"(TP {self.true_positives}/{self.n_vulnerable}, FP {self.false_positives}/{self.n_patched})",
        ]
        for c in self.cases:
            mark = "x" if c.hit else "!"
            lines.append(f"  [{mark}] {c.label:10} {c.expected_class:15} detected={c.detected} :: {os.path.basename(c.path)}")
        return "\n".join(lines)


def run_corpus(cases: list[Case], *, slither_provider: RawProvider, key: bytes, log: EventLog) -> Metrics:
    results: list[CaseResult] = []
    tp = fp = n_vuln = n_patched = 0

    for i, c in enumerate(cases):
        stem = os.path.splitext(os.path.basename(c.path))[0]
        rep = assess(
            AssessmentInput(contract_source=c.path, target=f"evm://{stem}"),
            log=log, key=key, slither_provider=slither_provider, sim_provider=None,
            operation_id=f"eval-{i}-{stem}",
        )
        detected = sorted({f.vulnerability_class for f in rep.findings if f.status != "rejected"})
        if c.label == "vulnerable":
            n_vuln += 1
            ok = c.expected_class in detected     # recall: found the expected class
            tp += 1 if ok else 0
        else:
            n_patched += 1
            ok = len(detected) == 0               # strict: a clean control flags NOTHING (any class)
            fp += 0 if ok else 1
        results.append(CaseResult(c.path, c.label, c.expected_class, detected, ok))

    return Metrics(
        recall=(tp / n_vuln) if n_vuln else 0.0,
        false_positive_rate=(fp / n_patched) if n_patched else 0.0,
        true_positives=tp, false_positives=fp,
        n_vulnerable=n_vuln, n_patched=n_patched, cases=results,
    )
