"""Metrics gate: the labeled corpus must have full recall and zero false
positives on the negative controls (plan critical acceptance). Real slither."""

from __future__ import annotations

import shutil

import pytest

from nazgul.evals.corpus import CORPUS
from nazgul.evals.runner import run_corpus
from nazgul.state.event_log import EventLog
from nazgul.tools.adapters.evm.subprocess_providers import slither_provider

pytestmark = pytest.mark.skipif(shutil.which("slither") is None, reason="slither not installed")


def test_corpus_recall_and_false_positive_rate(tmp_path):
    m = run_corpus(CORPUS, slither_provider=slither_provider, key=b"k", log=EventLog(tmp_path / "e.db"))
    assert m.recall == 1.0, m.summary()
    assert m.false_positive_rate == 0.0, m.summary()
