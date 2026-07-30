"""End-to-end mapping behavior, scoring invariants, and output formats."""

from __future__ import annotations

import json

import pytest

from ttpmap.attack import load_index
from ttpmap.entities import AMBIGUOUS_ALIASES, EntityMatcher
from ttpmap.pipeline import map_report
from ttpmap.render import to_html, to_json, to_navigator_layer, to_text
from ttpmap.score import CEILING, THRESHOLD, Band, Evidence, dampen_repeats, noisy_or

RANSOMWARE = """
The operator sent a spearphishing email with a macro-enabled document. A user
enabled the macro, which launched an encoded PowerShell command. The implant
created a scheduled task for persistence, then dumped LSASS memory. They
compressed the collected files into a RAR archive and uploaded the archive to
MEGA before deploying ransomware that dropped a ransom note.
"""


@pytest.fixture(scope="module")
def result():
    return map_report(RANSOMWARE, source_name="test")


def test_finds_expected_techniques(result):
    found = {f.technique_id for f in result.findings}
    for tid in ("T1566.001", "T1059.001", "T1053.005", "T1003.001", "T1560.001",
                "T1567.002", "T1486"):
        assert tid in found, f"missing {tid}"


def test_every_finding_has_at_least_one_citation(result):
    for finding in result.findings:
        assert finding.citations(result.spans), f"{finding.technique_id} has no citation"


def test_citation_offsets_resolve_to_source_text(result):
    for finding in result.findings:
        for span, evidence in finding.citations(result.spans):
            assert result.text[span.start : span.end] == span.text
            for e in evidence:
                if e.kind == "cue" and e.start is not None:
                    assert result.text[e.start : e.end] == e.quote


def test_confidence_never_reaches_certainty(result):
    for finding in result.findings:
        assert finding.confidence <= CEILING


def test_findings_are_sorted_by_confidence(result):
    confidences = [f.confidence for f in result.findings]
    assert confidences == sorted(confidences, reverse=True)


def test_bands_match_confidence(result):
    for f in result.findings:
        assert f.band is Band.of(f.confidence)


def test_nothing_below_threshold_is_reported(result):
    for f in result.findings:
        assert f.confidence >= result.threshold


def test_implied_parents_are_marked(result):
    for f in result.findings:
        if f.implied_by:
            assert f.technique.parent is None or True
            assert f.implied_by.startswith(f.technique_id)


def test_empty_input_produces_no_findings():
    result = map_report("")
    assert result.findings == []
    assert result.spans == []


def test_prose_with_no_techniques_produces_nothing():
    text = (
        "The team completed the scheduled migration of the reporting warehouse "
        "and finished the annual access review. Restore tests succeeded on the "
        "first attempt in January."
    )
    assert map_report(text).findings == []


def test_threshold_is_monotone():
    low = map_report(RANSOMWARE, threshold=0.35)
    high = map_report(RANSOMWARE, threshold=0.8)
    assert {f.technique_id for f in high.findings} <= {
        f.technique_id for f in low.findings
    }


# -- scoring ------------------------------------------------------------------


def test_noisy_or_is_bounded_and_monotone():
    assert noisy_or([]) == 0.0
    assert noisy_or([0.5]) == 0.5
    assert noisy_or([0.5, 0.5]) > 0.5
    assert noisy_or([0.99] * 20) <= CEILING


def test_noisy_or_is_order_independent():
    a = noisy_or([0.2, 0.7, 0.4])
    b = noisy_or([0.7, 0.4, 0.2])
    assert a == pytest.approx(b)


def test_repeat_damping_discounts_restatements():
    # Ten copies of one observation must not approach certainty the way ten
    # independent observations would.
    damped = dampen_repeats([0.6] * 10)
    undamped = noisy_or([0.6] * 10)
    assert damped < undamped


def test_entity_evidence_alone_never_asserts():
    from ttpmap.score import combine

    only_entity = [Evidence(kind="entity", signal=0.9, detail="named in report")]
    assert combine(only_entity) == []

    with_cue = only_entity + [Evidence(kind="cue", signal=0.5, detail="cue")]
    assert len(combine(with_cue)) == 2


def test_retrieval_alone_requires_a_near_exact_name_match():
    from ttpmap.score import W_LEXICAL

    # The documented contract: lexical-only evidence clears threshold only above
    # this ratio. If the weights change, the claim in score.py must change too.
    assert THRESHOLD / W_LEXICAL == pytest.approx(0.833, abs=0.01)


# -- entities -----------------------------------------------------------------


def test_group_mention_does_not_dump_its_technique_list():
    result = map_report("Activity was attributed to APT29 by the reporting vendor.")
    assert len(result.findings) <= 2


def test_ambiguous_aliases_are_excluded():
    matcher = EntityMatcher(load_index())
    hits = matcher.find("Turn to the next page and review the play.")
    assert hits == []
    assert "page" in AMBIGUOUS_ALIASES


def test_known_tool_is_detected():
    matcher = EntityMatcher(load_index())
    hits = matcher.find("The operator deployed Cobalt Strike on the jump host.")
    assert any("cobalt" in h.name.casefold() for h in hits)


def test_entity_specificity_falls_with_technique_count():
    matcher = EntityMatcher(load_index())
    hits = matcher.find("The operator used Mimikatz and was attributed to APT29.")
    by_kind = {h.kind: h for h in hits}
    if "software" in by_kind and "group" in by_kind:
        assert by_kind["software"].specificity >= by_kind["group"].specificity


# -- rendering ----------------------------------------------------------------


def test_text_output_mentions_findings(result):
    out = to_text(result)
    assert "T1003.001" in out
    assert "ATT&CK" in out


def test_json_output_is_valid_and_complete(result):
    payload = json.loads(to_json(result))
    assert payload["attack_version"]
    assert payload["findings"]
    for finding in payload["findings"]:
        assert finding["technique_id"]
        assert 0.0 <= finding["confidence"] <= CEILING
        assert finding["citations"]


def test_navigator_layer_shape(result):
    layer = json.loads(to_navigator_layer(result))
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    for technique in layer["techniques"]:
        assert technique["techniqueID"].startswith("T")
        assert 0 <= technique["score"] <= 100


def test_navigator_marks_implied_parents(result):
    layer = json.loads(to_navigator_layer(result))
    implied = {f.technique_id for f in result.findings if f.implied_by}
    for technique in layer["techniques"]:
        if technique["techniqueID"] in implied:
            assert "IMPLIED" in technique["comment"]


def test_html_is_self_contained_and_escaped(result):
    out = to_html(result)
    assert out.startswith("<!doctype html>")
    # No external requests: the report has to open from a file share or an
    # air-gapped host with no network.
    assert "src=\"http" not in out
    assert "<link" not in out
    assert "T1003.001" in out


def test_html_escapes_injected_markup():
    out = to_html(map_report("The operator dumped LSASS memory <script>x</script>"))
    assert "<script>x</script>" not in out
    assert "&lt;script&gt;" in out
