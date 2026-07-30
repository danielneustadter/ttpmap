"""Segmentation, stemming, and tokenization."""

from __future__ import annotations

import pytest

from ttpmap.text import (
    Span,
    find_phrase,
    looks_like_heading,
    split_sentences,
    stem,
    token_spans,
    tokenize,
)

# Convergence is the property the cue matcher depends on: every surface form of a
# concept must reduce to one stem, or a cue written in one tense silently fails on
# a report written in another.
WORD_FAMILIES = [
    ("exfiltrate", "exfiltrated", "exfiltration", "exfiltrates"),
    ("encrypt", "encrypted", "encryption"),
    ("execute", "executed", "execution"),
    ("move", "moved", "movement"),
    ("inject", "injected", "injection"),
    ("persist", "persisted", "persistence"),
    ("escalate", "escalated", "escalation"),
    ("collect", "collected", "collection"),
    ("obfuscate", "obfuscated", "obfuscation"),
    ("compress", "compressed", "compression"),
    ("enumerate", "enumerated", "enumeration"),
    ("session", "sessions"),
    ("archive", "archived"),
    ("disable", "disabled"),
    ("delete", "deleted", "deletion"),
]


@pytest.mark.parametrize("family", WORD_FAMILIES, ids=lambda f: f[0])
def test_stem_converges_within_family(family):
    stems = {stem(word) for word in family}
    assert len(stems) == 1, f"{family} did not converge: {stems}"


@pytest.mark.parametrize(
    "token", ["rundll32.exe", "T1003.001", "lsass", "windows", "rdp", "wmic", "7-zip"]
)
def test_stem_leaves_identifiers_alone(token):
    assert stem(token) == token


def test_stem_does_not_strip_plural_from_double_s():
    # "compress" -> "compres" -> "compr" was a real bug: the s-rules fired on a
    # word that only ends in a sibilant, so the stem never met "compressed".
    assert stem("compress") == "compress"
    assert stem("access") == "access"


def test_offsets_round_trip_to_source():
    text = "The operator dumped LSASS memory. It then cleared the event logs."
    for span in split_sentences(text):
        assert text[span.start : span.end] == span.text


def test_abbreviations_do_not_split_sentences():
    text = "The loader used e.g. rundll32.exe to run. Version 3.5 was observed."
    spans = split_sentences(text)
    assert len(spans) == 2
    assert "rundll32.exe" in spans[0].text


def test_blank_line_is_a_hard_boundary():
    spans = split_sentences("First paragraph text here\n\nSecond paragraph text here")
    assert len(spans) == 2


def test_short_fragments_are_dropped():
    # Segment markers and stubs carry no behavior and would only add noise.
    assert split_sentences("ok\n\n:\n\n---") == []


@pytest.mark.parametrize(
    "line,expected",
    [
        ("## Recommendations", True),
        ("# Incident Report: SALT MERIDIAN — Ransomware Deployment at a Firm", True),
        ("Technical Details", True),
        ("Mitigations:", True),
        ("The operator dumped LSASS memory.", False),
        ("They then cleared the Windows event logs and deleted shadow copies", False),
    ],
)
def test_heading_detection(line, expected):
    assert looks_like_heading(line) is expected


def test_markdown_heading_is_a_heading_regardless_of_length():
    long_title = "# " + "Incident Report Concerning A Very Long Fictional Title " * 3
    assert looks_like_heading(long_title) is True


def test_headings_are_flagged_on_spans():
    spans = split_sentences("## Recommendations\n\nDisable RDP at the perimeter.")
    assert spans[0].is_heading is True
    assert spans[1].is_heading is False


def test_tokenize_expands_dotted_subtokens():
    tokens = tokenize("rundll32.exe was used")
    assert "rundll32.exe" in tokens
    assert "rundll32" in tokens


def test_token_spans_carry_offsets():
    text = "dumped LSASS memory"
    tokens = token_spans(text)
    for token in tokens:
        assert text[token.start : token.end].casefold() == token.text


def test_token_matches_via_stem_and_subparts():
    (token,) = token_spans("rundll32.exe")
    assert token.matches("rundll32")
    (token,) = token_spans("exfiltration")
    assert token.matches(stem("exfiltrated"))


def test_find_phrase_tolerates_whitespace_runs():
    text = "the operator dumped\n   LSASS memory"
    assert find_phrase(text, "dumped LSASS") is not None


def test_span_snippet_truncates():
    span = Span("x" * 500, 0, 500)
    assert len(span.snippet(100)) <= 100
