"""Gazetteer integrity and cue matching.

The integrity tests here exist because of two authoring errors that shipped and
had to be caught by hand:

* ATT&CK renumbers techniques between versions. v19 split Defense Evasion into
  Stealth and Defense Impairment and moved T1562 to T1685/T1686/T1687, so cues
  written from memory pointed at IDs that no longer exist.
* A cue phrase is tokenized before matching, and stopword removal can silently
  collapse a multi-word phrase to one token. "beaconed to" became just "beacon",
  which then matched "Beacon intervals were long" and produced a false positive.
"""

from __future__ import annotations

import pytest

from ttpmap.attack import load_index
from ttpmap.gazetteer import (
    CONCLUSIVE,
    CUES,
    UNORDERED_TOKENS,
    _cue_tokens,
    cue_count,
    find_cues,
)
from ttpmap.text import token_spans


@pytest.fixture(scope="module")
def index():
    return load_index()


def test_every_cue_technique_exists_in_the_index(index):
    missing = sorted(tid for tid in CUES if tid not in index.techniques)
    assert not missing, (
        f"cues reference technique IDs absent from ATT&CK v{index.attack_version}: "
        f"{missing}"
    )


def test_no_multiword_cue_collapses_to_a_single_token():
    offenders = []
    for tid, cues in CUES.items():
        for phrase, _strength in cues:
            if len(phrase.split()) > 1 and len(_cue_tokens(phrase)) < 2:
                offenders.append((tid, phrase, _cue_tokens(phrase)))
    assert not offenders, (
        "these cues look specific but reduce to one token after stopword removal, "
        f"making them far broader than written: {offenders}"
    )


def test_no_cue_is_empty_after_tokenization():
    for tid, cues in CUES.items():
        for phrase, _ in cues:
            assert _cue_tokens(phrase), f"{tid}: {phrase!r} tokenizes to nothing"


def test_strengths_are_in_range():
    for tid, cues in CUES.items():
        for phrase, strength in cues:
            assert 0.0 < strength <= CONCLUSIVE, f"{tid}: {phrase!r} -> {strength}"


def test_gazetteer_has_meaningful_coverage():
    assert len(CUES) >= 80
    assert cue_count() >= 300


@pytest.mark.parametrize(
    "text,expected",
    [
        ("The operator dumped LSASS memory.", "T1003.001"),
        ("They cleared the Windows event logs.", "T1685.005"),
        ("Persistence used a scheduled task named EdgeUpdate.", "T1053.005"),
        ("The payload was UPX-packed.", "T1027.002"),
        ("They deleted volume shadow copies.", "T1490"),
        ("C2 was conducted over DNS using TXT records for command and control.",
         "T1071.004"),
        ("A web shell was written to the upload directory.", "T1505.003"),
        ("The actor moved laterally over RDP.", "T1021.001"),
    ],
)
def test_expected_cue_fires(text, expected):
    assert expected in {hit.technique_id for hit in find_cues(text)}


def test_gap_tolerance_allows_intervening_words():
    # "cleared the event logs" must survive an inserted "Windows".
    hits = {h.technique_id for h in find_cues("They cleared the Windows event logs.")}
    assert "T1685.005" in hits


def test_passive_voice_matches_for_three_token_cues():
    # Cue is written "terminated backup services"; the report uses passive voice.
    hits = {h.technique_id for h in find_cues("Backup services were terminated.")}
    assert "T1489" in hits


def test_two_token_cues_still_require_order():
    # Order is the only discriminator left at two tokens. "service execution"
    # must not fire on "code execution as the web service user".
    hits = {
        h.technique_id
        for h in find_cues("achieving remote code execution as the web service user")
    }
    assert "T1569.002" not in hits


def test_unordered_window_does_not_span_unrelated_clauses():
    # "enumerated directories" should not be satisfied by "enumerated domain
    # accounts and queried Active Directory".
    hits = {
        h.technique_id
        for h in find_cues(
            "the operator enumerated domain accounts and queried Active Directory"
        )
    }
    assert "T1083" not in hits


def test_cue_offsets_point_at_real_text():
    text = "Roughly two hours later the operator dumped LSASS memory on the host."
    for hit in find_cues(text):
        assert text[hit.start : hit.end] == hit.matched_text


def test_strongest_cue_wins_for_overlapping_region():
    # "dumped lsass" (conclusive) and bare "lsass" (strong) overlap; the region
    # should be claimed once, by the more specific phrase.
    hits = [h for h in find_cues("the operator dumped LSASS memory") if h.technique_id == "T1003.001"]
    assert len(hits) >= 1
    assert max(h.strength for h in hits) == CONCLUSIVE


def test_unordered_threshold_is_three():
    assert UNORDERED_TOKENS == 3


def test_stemming_lets_one_cue_cover_inflections():
    # Cue is "exfiltrated over the c2 channel".
    hits = {
        h.technique_id
        for h in find_cues("exfiltration over the C2 channel was observed")
    }
    assert "T1041" in hits


def test_token_spans_used_by_cues_drop_stopwords():
    assert [t.text for t in token_spans("the of and")] == []
