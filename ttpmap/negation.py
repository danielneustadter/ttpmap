"""Negation, hypothetical, and recommendation scope detection.

The dominant false-positive source in automated ATT&CK mapping is not bad
retrieval — it is mapping text that says a technique *did not* happen:

    "We found no evidence of lateral movement over RDP."      -> not T1021.001
    "An unpatched server could allow remote code execution."   -> not T1190
    "Recommendation: disable RDP at the perimeter."            -> not T1021.001

All three read, to a bag-of-words matcher, exactly like the affirmative case.
An IR report's Recommendations section will happily produce a dozen findings
describing things the defender should do, presented as adversary behavior.

This module marks matches whose surrounding clause is negated, hypothetical, or
advisory. The pipeline discounts or drops them, and records the reason so the
suppression is visible rather than silent.

Scope resolution here is clause-level and lexical — it has no parser, and it will
miss constructions it has no trigger for. Known residual gaps are listed in the
README limitations section and exercised by tests/test_negation.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Scope(str, Enum):
    AFFIRMED = "affirmed"
    NEGATED = "negated"
    HYPOTHETICAL = "hypothetical"
    ADVISORY = "advisory"


# Phrases asserting a behavior was absent or ruled out.
NEGATION_TRIGGERS = (
    "no evidence of",
    "no evidence that",
    "no indication of",
    "no indication that",
    "found no",
    "did not observe",
    "did not identify",
    "did not find",
    "were not able to",
    "was not observed",
    "were not observed",
    "was not identified",
    "were not identified",
    "not observed",
    "was not detected",
    "were not detected",
    "no sign of",
    "no signs of",
    "ruled out",
    "we rule out",
    "absent any",
    "there is no",
    "there was no",
    "without any",
    "no longer",
    "never",
    "neither",
    "does not appear",
    "do not appear",
    "did not appear",
    "no such activity",
)

# Negation that *follows* what it negates: "exfiltration to cloud storage was not
# observed". Backward-only scope detection misses these entirely, and they are
# common in the findings sections of IR reports, where analysts enumerate what
# they looked for and did not find.
POST_NEGATION_TRIGGERS = (
    "was not observed",
    "were not observed",
    "was not identified",
    "were not identified",
    "was not detected",
    "were not detected",
    "was not found",
    "were not found",
    "was not present",
    "were not present",
    "did not occur",
    "was ruled out",
    "were ruled out",
    "could not be confirmed",
    "could not be substantiated",
    "was not evidenced",
    "remains unsubstantiated",
    "did not take place",
    "found none",
    "found nothing",
    "returned no results",
    "with negative results",
)

# How far forward a grammatical negation may bind. Much tighter than POST_REACH:
# this catches "Ransomware was not deployed" and "the archive was not exfiltrated",
# where the auxiliary sits immediately after the technique it negates. A wider
# window would let a negation reach across an entire clause it has no bearing on.
FORWARD_SHORT_REACH = 28

# Deliberately NOT treated as negation: "was blocked", "was quarantined",
# "attempt failed", "did not succeed".
#
# These describe the *outcome* of a technique, not its absence. A phishing email
# stopped by the mail gateway is still T1566.001 — the adversary used the
# technique and a control defeated it. Threat intel maps attempted behavior, so
# suppressing these would systematically under-report what an actor actually did.
# Absence of evidence and evidence of a blocked attempt are different claims, and
# conflating them is an analytic error, not a tuning choice.
ATTEMPTED_MARKERS = (
    "was blocked",
    "were blocked",
    "was prevented",
    "were prevented",
    "was quarantined",
    "were quarantined",
    "attempt failed",
    "did not succeed",
    "was unsuccessful",
    "were unsuccessful",
)

# Framing that describes a possibility rather than an observation.
HYPOTHETICAL_TRIGGERS = (
    "could allow",
    "could enable",
    "could be used to",
    "could permit",
    "would allow",
    "would enable",
    "would permit",
    "may allow",
    "might allow",
    "if an attacker",
    "if an adversary",
    "an attacker could",
    "an adversary could",
    "an attacker might",
    "an adversary might",
    "were an attacker",
    "in theory",
    "hypothetically",
    "the risk of",
    "risks of",
    "potential for",
    "the possibility of",
    "exposes the organization to",
    "leaves the organization open to",
    "susceptible to",
    "vulnerable to",
    "at risk of",
)

# Defensive guidance. Everything here describes what the reader should do.
ADVISORY_TRIGGERS = (
    "recommend",
    "recommended",
    "recommendation",
    "recommendations",
    "we advise",
    "should disable",
    "should block",
    "should restrict",
    "should enforce",
    "should implement",
    "should review",
    "should rotate",
    "should patch",
    "consider disabling",
    "consider blocking",
    "consider restricting",
    "to mitigate",
    "as a mitigation",
    "mitigation:",
    "mitigations:",
    "remediation:",
    "remediation steps",
    "hardening guidance",
    "best practice",
    "in order to prevent",
    "to prevent",
    "to reduce the risk",
    "defenders should",
    "organizations should",
)

_SCOPE_ORDER = (
    (Scope.NEGATED, NEGATION_TRIGGERS),
    (Scope.ADVISORY, ADVISORY_TRIGGERS),
    (Scope.HYPOTHETICAL, HYPOTHETICAL_TRIGGERS),
)

# Grammatical negation, as opposed to the fixed phrases above. Enumerating every
# "did not <verb>" combination is hopeless — "did not clear the event logs", "did
# not deploy ransomware", "was not able to escalate" — so the auxiliary itself is
# the trigger. Reach is short (SHORT_REACH) because these bind tightly to the verb
# they negate and would otherwise swallow the rest of the sentence.
SHORT_NEGATION_TRIGGERS = (
    "did not",
    "does not",
    "do not",
    "was not",
    "were not",
    "is not",
    "are not",
    "has not",
    "have not",
    "had not",
    "cannot",
    "can not",
    "will not",
    "would not",
    "none of",
    "no",
)

SHORT_REACH = 40

# Modal framing: "an attacker with local admin rights could disable the antivirus".
# The fixed-phrase list cannot catch this because arbitrary text sits between "an
# attacker" and "could".
#
# "could have"/"might have"/"may have" are excluded deliberately: those hedge an
# assertion about something that probably *did* happen ("the operator may have
# exfiltrated data"), which an analyst would map with reduced confidence rather
# than discard. Bare "may" is excluded for the same reason.
_MODAL_RE = re.compile(r"(?<![A-Za-z0-9])(could|would|might)(?!\s+have)(?![A-Za-z0-9])", re.IGNORECASE)


def _compile(phrases: tuple[str, ...]) -> re.Pattern[str]:
    body = "|".join(
        r"\s+".join(re.escape(p) for p in phrase.split()) for phrase in phrases
    )
    return re.compile(rf"(?<![A-Za-z0-9])(?:{body})(?![A-Za-z0-9])", re.IGNORECASE)


_PATTERNS = {scope: _compile(triggers) for scope, triggers in _SCOPE_ORDER}
_SHORT_NEG_PATTERN = _compile(SHORT_NEGATION_TRIGGERS)
_POST_PATTERN = _compile(POST_NEGATION_TRIGGERS)

# Forward reach is shorter than backward: a trailing qualifier binds tightly to the
# clause it closes, and a longer window would let it reach into the next sentence.
POST_REACH = 90

# Clause boundaries that end a trigger's reach. "No evidence of exfiltration, but
# the operator did dump LSASS" must not suppress the LSASS match.
_CLAUSE_BREAK = re.compile(
    r";|\s+(?:but|however|although|though|whereas|while|yet)\s+|(?<=[.!?])\s+",
    re.IGNORECASE,
)

# How far back a trigger reaches, in characters. Long enough for "we found no
# evidence that the operator moved laterally over RDP", short enough that a
# trigger in one sentence does not blanket the next clause.
REACH = 160


@dataclass(frozen=True)
class ScopeMark:
    scope: Scope
    trigger: str
    trigger_start: int
    trigger_end: int

    @property
    def suppresses(self) -> bool:
        """Whether a match under this scope should be withheld from findings."""
        return self.scope is not Scope.AFFIRMED


def classify(
    text: str,
    match_start: int,
    match_end: int,
    *,
    sentence_start: int = 0,
    sentence_end: int | None = None,
) -> ScopeMark | None:
    """Return the scope governing a match, or None if it reads as affirmed.

    A trigger governs the match when it appears before it, within REACH
    characters, with no clause boundary in between.

    Scope never crosses a sentence boundary: callers pass the enclosing sentence's
    offsets and the search windows are clamped to them. Without that clamp a
    trigger anywhere nearby leaks — in testing, the phrase "explicitly ruled out"
    in a document's italic preamble suppressed a finding two paragraphs later.
    The one deliberate exception is the section-heading rule below, which is
    *supposed* to reach across sentences.
    """
    sentence_end = len(text) if sentence_end is None else sentence_end
    window_start = max(sentence_start, match_start - REACH)
    prefix = text[window_start:match_start]

    best: ScopeMark | None = None
    best_pos = -1

    for scope, pattern in _PATTERNS.items():
        for m in pattern.finditer(prefix):
            between = prefix[m.end() :]
            if _CLAUSE_BREAK.search(between):
                continue
            # Nearest governing trigger wins.
            if m.start() > best_pos:
                best_pos = m.start()
                best = ScopeMark(
                    scope=scope,
                    trigger=m.group(0),
                    trigger_start=window_start + m.start(),
                    trigger_end=window_start + m.end(),
                )

    # Grammatical negation and modal framing, searched in a short backward window.
    short_base = max(sentence_start, match_start - SHORT_REACH)
    short_prefix = text[short_base:match_start]
    for pattern, scope in ((_SHORT_NEG_PATTERN, Scope.NEGATED), (_MODAL_RE, Scope.HYPOTHETICAL)):
        for m in pattern.finditer(short_prefix):
            if _CLAUSE_BREAK.search(short_prefix[m.end() :]):
                continue
            if m.start() > best_pos:
                best_pos = m.start()
                best = ScopeMark(
                    scope=scope,
                    trigger=m.group(0),
                    trigger_start=short_base + m.start(),
                    trigger_end=short_base + m.end(),
                )

    if best is not None:
        return best

    # Grammatical negation immediately following: "Ransomware was not deployed."
    near = text[match_end : min(sentence_end, match_end + FORWARD_SHORT_REACH)]
    for m in _SHORT_NEG_PATTERN.finditer(near):
        if _CLAUSE_BREAK.search(near[: m.start()]):
            break
        return ScopeMark(
            scope=Scope.NEGATED,
            trigger=m.group(0),
            trigger_start=match_end + m.start(),
            trigger_end=match_end + m.end(),
        )

    # Trailing qualifiers: "exfiltration to cloud storage was not observed", or
    # "Exposed RDP ... could allow an attacker to obtain interactive access".
    suffix = text[match_end : min(sentence_end, match_end + POST_REACH)]
    for pattern, scope in ((_POST_PATTERN, Scope.NEGATED), (_MODAL_RE, Scope.HYPOTHETICAL)):
        for m in pattern.finditer(suffix):
            if _CLAUSE_BREAK.search(suffix[: m.start()]):
                break
            return ScopeMark(
                scope=scope,
                trigger=m.group(0),
                trigger_start=match_end + m.start(),
                trigger_end=match_end + m.end(),
            )

    # A heading like "Recommendations" on its own line governs what follows it,
    # even across the sentence boundary a clause check would otherwise respect.
    return _governing_heading(text, match_start)


_HEADING_RE = re.compile(
    r"^[ \t]*(?:#+[ \t]*)?"
    r"(recommendations?|mitigations?|remediation|hardening|guidance|"
    r"defensive measures|next steps|what to do)"
    r"[ \t]*:?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)


def _governing_heading(text: str, match_start: int) -> ScopeMark | None:
    """Find the nearest section heading above the match, if it is advisory.

    Reports put their defensive guidance under a heading and then write it as
    plain imperatives ("Disable SMBv1.", "Rotate all service account passwords.")
    with no per-sentence trigger to catch. Without this, the Recommendations
    section becomes the highest-yield source of false findings in the document.
    """
    last: ScopeMark | None = None
    for m in _HEADING_RE.finditer(text, 0, match_start):
        last = ScopeMark(
            scope=Scope.ADVISORY,
            trigger=m.group(1),
            trigger_start=m.start(1),
            trigger_end=m.end(1),
        )
    if last is None:
        return None
    # Only governs until the next non-advisory heading.
    tail = text[last.trigger_end : match_start]
    if _NEUTRAL_HEADING_RE.search(tail):
        return None
    return last


_NEUTRAL_HEADING_RE = re.compile(
    r"^[ \t]*(?:#+[ \t]*)?"
    r"(timeline|summary|overview|background|findings?|analysis|"
    r"technical details?|observed activity|attribution|indicators?|"
    r"appendix|scope|executive summary)"
    r"[ \t]*:?[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
