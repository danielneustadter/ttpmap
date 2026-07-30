"""Regression thresholds for the eval harness.

The bounds here are floors, not targets. They exist so a change that quietly
degrades mapping quality fails CI instead of being noticed months later. The
tuned-set floors are deliberately below the current perfect score: that score
reflects tuning against these fixtures and should not be treated as a
specification.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ttpmap.evaluate import run
from ttpmap.score import Band

HELDOUT_DIR = Path(__file__).resolve().parent.parent / "fixtures" / "heldout"


@pytest.fixture(scope="module")
def tuned():
    return run()


@pytest.fixture(scope="module")
def heldout():
    return run(fixture_dir=HELDOUT_DIR, labels_path=HELDOUT_DIR / "labels.json")


def test_no_must_not_violations_on_tuned_set(tuned):
    # Each violation is a technique the report explicitly ruled out, advised
    # against, or framed hypothetically. These are correctness failures.
    assert tuned.violations == []


def test_no_must_not_violations_on_heldout(heldout):
    assert heldout.violations == []


def test_control_documents_produce_no_findings(tuned):
    assert tuned.controls, "control fixtures are missing from the suite"
    for doc in tuned.controls:
        assert doc.predicted == set(), f"{doc.name} invented {sorted(doc.predicted)}"


def test_advisory_control_actually_suppresses_something(tuned):
    # A control passing because nothing matched at all would prove nothing; the
    # advisory fixture must show the scope detector doing work.
    advisory = next(d for d in tuned.controls if d.name == "advisory-heavy")
    assert advisory.suppressed_count >= 5


def test_tuned_set_meets_floors(tuned):
    precision, recall, f1 = tuned.micro()
    assert precision >= 0.90
    assert recall >= 0.85
    assert f1 >= 0.88


def test_heldout_meets_floors(heldout):
    # Lower than the tuned floors on purpose. This set was written after the
    # matcher was frozen and is the honest measure of generalization.
    precision, recall, f1 = heldout.micro()
    assert precision >= 0.85
    assert recall >= 0.65
    assert f1 >= 0.72


def test_rollup_is_never_worse_than_exact(tuned, heldout):
    for report in (tuned, heldout):
        exact = report.micro()
        rollup = report.micro(rollup=True)
        assert rollup[2] >= exact[2] - 1e-9


def test_raising_the_band_floor_does_not_increase_predictions():
    everything = run()
    high_only = run(min_band=Band.HIGH)
    for a, b in zip(everything.scored, high_only.scored):
        assert b.predicted <= a.predicted


def test_report_serializes(tuned):
    payload = tuned.to_dict()
    assert payload["attack_version"]
    assert payload["documents"]
    assert "micro_exact" in payload and "micro_rollup" in payload


def test_formatted_report_mentions_controls(tuned):
    text = tuned.format_text()
    assert "Control documents" in text
    assert "must_not" in text
