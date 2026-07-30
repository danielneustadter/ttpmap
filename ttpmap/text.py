"""Tokenization and offset-preserving segmentation.

Every span this module emits carries exact (start, end) character offsets into
the original report. Those offsets are load-bearing: a mapping is only auditable
if an analyst can highlight the sentence that produced it, so nothing downstream
is allowed to work with detached strings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Keep dotted/hyphenated technical tokens intact: rundll32.exe, T1055, spear-phishing.
_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:[.\-_][A-Za-z0-9]+)*")

# Abbreviations that must not end a sentence.
_ABBREV = {
    "e.g", "i.e", "etc", "vs", "cf", "dr", "mr", "mrs", "ms", "jr", "sr",
    "inc", "ltd", "co", "corp", "fig", "no", "approx", "al", "u.s", "u.k",
    "ip", "no", "vol", "sec", "art",
}

_STOPWORDS = frozenset("""
a an the and or but if then than that this these those of in on at to for from by with
without within into onto over under again further is are was were be been being am do
does did doing have has had having can could should would may might must will shall
it its it's as such other others via using use used uses also more most some any all
both each few own same so too very not no nor only own s t just don now
""".split())

# ATT&CK prose boilerplate. IDF already discounts these, but dropping them keeps
# short technique names from being diluted by filler.
_ATTACK_BOILERPLATE = frozenset("""
adversary adversaries attacker attackers technique techniques may attempt attempts
target targets targeted victim victims system systems user users file files
""".split())


# Suffix rules, longest first. Deliberately light — this is not Porter.
#
# The requirement is *convergence*, not linguistic correctness: every surface form
# of a concept must reduce to one string, or a cue written as "exfiltrated" will
# silently fail on a report that says "exfiltration". Rules are applied
# repeatedly (see _PASSES) so plural-plus-derivational forms like "sessions"
# reduce the same way "session" does, and a trailing "e" is always dropped so
# "-ate"/"-ated"/"-ation" collapse together.
#
# tests/test_text.py asserts convergence for the word families that matter here.
_SUFFIX_RULES: tuple[tuple[str, str], ...] = (
    ("ization", "ize"),
    ("iveness", "ive"),
    ("ication", "ify"),
    ("ability", "able"),
    ("ement", "e"),
    ("ance", ""),
    ("ence", ""),
    ("ment", ""),
    ("ness", ""),
    ("ion", ""),
    ("ing", ""),
    ("ies", "y"),
    ("ied", "y"),
    ("ally", ""),
    ("edly", ""),
    ("ly", ""),
    ("ed", ""),
    ("es", ""),
    ("s", ""),
)

MIN_STEM = 3
_PASSES = 2

# The plural rules must not fire on words that merely end in a sibilant: English
# never forms a plural by leaving a bare "ss". Without this guard "compress"
# reduces to "compres" and then "compr", while "compressed" stops at "compress" —
# the two never meet, and the cue silently fails to match.
_S_RULES = frozenset({"s", "es"})
_NO_S_STRIP = ("ss", "us", "is")

# Tokens left exactly as written: protocol names, acronyms, and identifiers where
# any normalization is noise rather than help.
_NO_STEM = frozenset(
    {
        "windows", "lsass", "ntds", "https", "dns", "tls", "ssh", "rdp", "smb",
        "wmi", "sam", "kerberos", "ntlm", "llmnr", "was", "has", "its", "this",
        "less", "analysis", "bias",
    }
)


def stem(token: str) -> str:
    """Reduce a token to a convergent stem.

    Tokens containing digits or separators are returned untouched: rundll32.exe
    and T1003.001 must never be altered.
    """
    if token in _NO_STEM:
        return token
    if any(ch.isdigit() for ch in token) or any(sep in token for sep in ".-_"):
        return token

    base = token
    for _ in range(_PASSES):
        if len(base) <= MIN_STEM:
            break
        for suffix, replacement in _SUFFIX_RULES:
            if not base.endswith(suffix):
                continue
            if suffix in _S_RULES and base.endswith(_NO_S_STRIP):
                continue
            candidate = base[: -len(suffix)] + replacement
            if len(candidate) >= MIN_STEM:
                base = candidate
                break
        else:
            break

    # Always drop a single trailing "e". This is what makes "exfiltrate" (from
    # "exfiltration") and "exfiltrat" (from "exfiltrated") land on one stem.
    if len(base) > MIN_STEM and base.endswith("e"):
        base = base[:-1]
    return base


def tokenize(text: str, *, drop_boilerplate: bool = False) -> list[str]:
    """Lowercase alphanumeric tokens, plus sub-tokens of dotted/hyphenated terms.

    'rundll32.exe' yields ['rundll32.exe', 'rundll32', 'exe'] so a report saying
    'rundll32' still matches a technique that writes 'rundll32.exe'.
    """
    out: list[str] = []
    stop = _STOPWORDS | (_ATTACK_BOILERPLATE if drop_boilerplate else frozenset())
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0).casefold()
        if token in stop or (len(token) == 1 and token.isalpha()):
            continue
        out.append(stem(token))
        if any(sep in token for sep in ".-_"):
            for part in re.split(r"[.\-_]", token):
                if len(part) > 1 and part not in stop:
                    out.append(stem(part))
    return out


@dataclass(frozen=True)
class Token:
    """A surface token with its offsets, for proximity matching."""

    text: str
    start: int
    end: int
    stemmed: str = ""

    @property
    def parts(self) -> list[str]:
        """Sub-tokens of a dotted/hyphenated term, with their stems."""
        raw = [p for p in re.split(r"[.\-_]", self.text) if p]
        return raw + [stem(p) for p in raw]

    def matches(self, cue_stem: str) -> bool:
        """Whether a stemmed cue token matches this text token.

        Both sides are stemmed, so the single cue "exfiltrated" fires on
        "exfiltration"; dotted sub-parts are also checked so "rundll32" fires on
        "rundll32.exe".
        """
        if cue_stem in (self.text, self.stemmed):
            return True
        return cue_stem in self.parts


def token_spans(text: str) -> list[Token]:
    """Surface tokens with offsets, stopwords dropped, no sub-token expansion.

    Used by the cue matcher, which needs positions and ordering. Distinct from
    tokenize(), which expands sub-tokens for retrieval where offsets don't matter.
    """
    out: list[Token] = []
    for match in _TOKEN_RE.finditer(text):
        token = match.group(0).casefold()
        if token in _STOPWORDS:
            continue
        out.append(Token(token, match.start(), match.end(), stem(token)))
    return out


@dataclass(frozen=True)
class Span:
    """A segment of the source report, with offsets back into it."""

    text: str
    start: int
    end: int
    index: int = 0
    is_heading: bool = False

    def snippet(self, limit: int = 240) -> str:
        collapsed = " ".join(self.text.split())
        if len(collapsed) <= limit:
            return collapsed
        return collapsed[: limit - 1].rstrip() + "…"


def _is_sentence_end(text: str, i: int) -> bool:
    """Is the terminator at text[i] a real sentence boundary?"""
    ch = text[i]
    if ch not in ".!?":
        return False

    if ch == ".":
        # Abbreviation check: look back at the word preceding the period.
        j = i - 1
        while j >= 0 and (text[j].isalnum() or text[j] in ".-"):
            j -= 1
        word = text[j + 1 : i].casefold().rstrip(".")
        if word in _ABBREV:
            return False
        # Single initial ("J. Smith") or a numbered list marker.
        if len(word) == 1 and word.isalpha():
            return False
        # Decimal or version number: 3.5, T1003.001
        if word and word[-1].isdigit() and i + 1 < len(text) and text[i + 1].isdigit():
            return False

    # Must be followed by whitespace/EOF, then eventually an uppercase-ish start.
    k = i + 1
    while k < len(text) and text[k] in "\"')]}”’":
        k += 1
    if k >= len(text):
        return True
    if not text[k].isspace():
        return False
    return True


def split_sentences(text: str) -> list[Span]:
    """Segment into sentences, preserving exact offsets.

    Deliberately a hand-rolled splitter rather than an NLP dependency: the tool
    has to run in offline/air-gapped environments, and sentence splitting is the
    one place where a heavyweight model buys very little.
    """
    spans: list[Span] = []
    start = 0
    i = 0
    n = len(text)

    while i < n:
        # A blank line is always a hard boundary (bullet lists, headings).
        if text[i] == "\n":
            j = i
            newlines = 0
            while j < n and text[j].isspace():
                if text[j] == "\n":
                    newlines += 1
                j += 1
            if newlines >= 2 or _looks_like_list_item(text, j):
                _append(spans, text, start, i)
                start = j
                i = j
                continue

        if _is_sentence_end(text, i):
            _append(spans, text, start, i + 1)
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            start = j
            i = j
            continue
        i += 1

    _append(spans, text, start, n)
    return [
        Span(s.text, s.start, s.end, idx, looks_like_heading(s.text))
        for idx, s in enumerate(spans)
    ]


# A heading is a short standalone line with no sentence-ending punctuation.
# They must be segmented (the scope detector needs them to find "Recommendations")
# but never mapped: "Technical Details" otherwise retrieves against ATT&CK's
# "Search Open Technical Databases" and emits a finding from a section title.
_HEADING_MAX_CHARS = 64
_HEADING_MAX_WORDS = 8


def looks_like_heading(text: str) -> bool:
    collapsed = " ".join(text.split())
    stripped = collapsed.lstrip("#").strip()
    if not stripped:
        return False
    # An explicit markdown heading is a heading at any length. Checking length
    # first would let a long document title ("# Incident Report: SALT MERIDIAN —
    # Ransomware Deployment at ...") through as prose, and its own title would
    # then be cited as evidence for the techniques it names.
    if collapsed.startswith("#"):
        return True
    if len(collapsed) > _HEADING_MAX_CHARS:
        return False
    if collapsed.endswith((".", "!", "?")):
        return False
    if len(collapsed.split()) > _HEADING_MAX_WORDS:
        return False
    if stripped.endswith(":"):
        return True
    words = [w for w in stripped.split() if w[0].isalpha()]
    if not words:
        return False
    capitalized = sum(1 for w in words if w[0].isupper())
    return capitalized == len(words) or stripped.isupper()


def _looks_like_list_item(text: str, pos: int) -> bool:
    return bool(re.match(r"[-*•·]\s|\d+[.)]\s", text[pos : pos + 4]))


def _append(spans: list[Span], text: str, start: int, end: int) -> None:
    raw = text[start:end]
    stripped = raw.strip()
    if not stripped:
        return
    lead = len(raw) - len(raw.lstrip())
    real_start = start + lead
    real_end = real_start + len(stripped)
    # Ignore fragments too short to describe a behavior (headings, "Summary:").
    if len(stripped) < 12 or not any(c.isalpha() for c in stripped):
        return
    spans.append(Span(stripped, real_start, real_end, 0))


def find_phrase(text: str, phrase: str, *, start: int = 0) -> tuple[int, int] | None:
    """Locate a phrase case-insensitively, tolerating runs of whitespace.

    Returns offsets into `text`, or None. Used to anchor gazetteer hits to real
    positions instead of trusting that the phrase appeared verbatim.
    """
    parts = [re.escape(p) for p in phrase.split()]
    if not parts:
        return None
    pattern = re.compile(r"\b" + r"\s+".join(parts) + r"\b", re.IGNORECASE)
    match = pattern.search(text, start)
    return (match.start(), match.end()) if match else None
