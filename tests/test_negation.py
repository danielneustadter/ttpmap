"""Negation, hypothetical, and advisory scope.

This is the module that decides whether the tool reports things a report says did
NOT happen. Every case below corresponds to a phrasing that produced a false
positive during development.
"""

from __future__ import annotations

import pytest

from ttpmap.negation import Scope, classify
from ttpmap.pipeline import map_report


def _scope_of(text: str, needle: str) -> Scope | None:
    start = text.index(needle)
    mark = classify(text, start, start + len(needle))
    return mark.scope if mark else None


@pytest.mark.parametrize(
    "text,needle",
    [
        ("We found no evidence of lateral movement over RDP.", "RDP"),
        ("We did not observe credential dumping on any host.", "credential dumping"),
        ("Exfiltration to cloud storage was not observed.", "cloud storage"),
        ("Ransomware was not deployed.", "Ransomware"),
        ("We checked for a minidump of lsass and found none.", "minidump of lsass"),
        ("The operator did not clear the Windows event logs.", "clear the Windows event logs"),
        ("There was no indication of credential dumping.", "credential dumping"),
    ],
)
def test_negated_phrasings(text, needle):
    assert _scope_of(text, needle) is Scope.NEGATED


@pytest.mark.parametrize(
    "text,needle",
    [
        ("An unpatched appliance could allow remote code execution.", "remote code execution"),
        ("An attacker with local admin rights could disable the antivirus.", "disable the antivirus"),
        ("This configuration is susceptible to kerberoasting.", "kerberoasting"),
        ("Exposed RDP could allow an attacker to obtain access.", "Exposed RDP"),
        ("The absence of MFA leaves the organization open to credential stuffing.", "credential stuffing"),
    ],
)
def test_hypothetical_phrasings(text, needle):
    assert _scope_of(text, needle) is Scope.HYPOTHETICAL


@pytest.mark.parametrize(
    "text,needle",
    [
        ("We recommend disabling RDP at the perimeter.", "RDP"),
        ("Consider blocking PowerShell for standard users.", "PowerShell"),
        ("Organizations should rotate all service account passwords.", "service account passwords"),
        ("To prevent kerberoasting, set long random passwords.", "kerberoasting"),
    ],
)
def test_advisory_phrasings(text, needle):
    assert _scope_of(text, needle) is Scope.ADVISORY


@pytest.mark.parametrize(
    "text,needle",
    [
        # Outcome, not absence. A blocked technique was still attempted, and threat
        # intel maps attempted behavior — suppressing these would under-report.
        ("The phishing attachment was blocked by the mail gateway.", "phishing attachment"),
        ("The exploitation attempt failed against the patched host.", "exploitation"),
        ("The dropper was quarantined by the endpoint agent.", "dropper"),
        # Hedged assertion about something that probably did happen.
        ("The operator may have exfiltrated data over the C2 channel.", "exfiltrated"),
        ("The actor could have dumped LSASS memory earlier in the intrusion.", "dumped LSASS"),
    ],
)
def test_not_suppressed(text, needle):
    assert _scope_of(text, needle) is None


def test_clause_break_stops_a_trigger():
    text = "We found no evidence of exfiltration; however, the operator dumped LSASS memory."
    assert _scope_of(text, "dumped LSASS memory") is None


def test_scope_does_not_cross_a_sentence_boundary():
    # A trigger in a document preamble once suppressed a finding two paragraphs
    # later, because the backward window was bounded by characters, not sentences.
    text = (
        "Roughly half the techniques named here are explicitly ruled out.\n\n"
        "## Confirmed Activity\n\n"
        "The operator authenticated using compromised credentials."
    )
    result = map_report(text)
    assert "T1078" in {f.technique_id for f in result.findings}


def test_recommendations_heading_governs_plain_imperatives():
    text = (
        "## Recommendations\n\n"
        "Disable RDP at the perimeter. Clear the event logs after review.\n"
    )
    result = map_report(text)
    assert result.findings == []
    assert {s.scope for s in result.suppressed} == {Scope.ADVISORY}


def test_neutral_heading_ends_advisory_scope():
    text = (
        "## Recommendations\n\nRotate all service account passwords.\n\n"
        "## Technical Details\n\nThe operator dumped LSASS memory on the jump host.\n"
    )
    result = map_report(text)
    assert "T1003.001" in {f.technique_id for f in result.findings}


def test_suppressed_findings_are_recorded_not_silently_dropped():
    text = "We found no evidence of lateral movement over RDP."
    result = map_report(text)
    assert result.findings == []
    assert any(s.technique_id == "T1021.001" for s in result.suppressed)
