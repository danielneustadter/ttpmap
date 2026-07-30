"""The mapping pipeline: report text in, cited technique assessments out."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .attack import AttackIndex, Technique, cached_index
from .bm25 import BM25
from .entities import EntityHit, EntityMatcher
from .gazetteer import find_cues
from .negation import Scope, classify
from .score import (
    THRESHOLD,
    Assessment,
    Band,
    Evidence,
    combine,
    dampen_repeats,
)
from .text import Span, split_sentences, tokenize

# Retrieval look-depth per span. Wide enough that the right technique is usually
# somewhere in the pool, narrow enough that scoring is not dominated by noise.
CANDIDATE_DEPTH = 12

# Field weights for the two retrieval indexes. A hit on a technique's *name* is
# far more discriminative than one somewhere in its several-paragraph description.
W_NAME = 0.70
W_BODY = 0.30

# Distinct query terms a technique must share with the sentence before its
# retrieval score is trusted at face value. Below this, the score is scaled down
# hard: a single coincidental rare word ("vendor", "document") normalizes to near
# the ceiling on a short sentence and otherwise produces a confident-looking
# finding from nothing.
MIN_OVERLAP = 3
_OVERLAP_SCALE = {0: 0.0, 1: 0.22, 2: 0.6}


def _overlap_factor(shared_terms: int) -> float:
    return _OVERLAP_SCALE.get(shared_terms, 1.0)


@dataclass
class Finding:
    """A technique mapped to a document, with every span that supports it."""

    technique: Technique
    confidence: float
    band: Band
    assessments: list[Assessment] = field(default_factory=list)
    implied_by: str | None = None  # set when a parent is implied by a sub-technique

    @property
    def technique_id(self) -> str:
        return self.technique.id

    @property
    def corroborated(self) -> bool:
        return any(a.corroborated for a in self.assessments)

    @property
    def channels(self) -> set[str]:
        return {e.kind for a in self.assessments for e in a.evidence}

    def citations(self, spans: list[Span]) -> list[tuple[Span, list[Evidence]]]:
        """Supporting spans, strongest first, each with its evidence."""
        rows = [
            (spans[a.span_index], a.evidence)
            for a in sorted(self.assessments, key=lambda x: -x.confidence)
            if 0 <= a.span_index < len(spans)
        ]
        return rows


@dataclass
class Suppressed:
    """A match withheld because its clause was negated, advisory, or theoretical.

    Surfaced in output on purpose: "we saw this phrasing and deliberately did not
    map it" is information an analyst needs to trust the tool, and it is the fastest
    way to notice the scope detector misfiring.
    """

    technique_id: str
    technique_name: str
    scope: Scope
    trigger: str
    quote: str
    span_index: int


@dataclass
class MappingResult:
    source_name: str
    text: str
    spans: list[Span]
    findings: list[Finding]
    entity_hits: list[EntityHit]
    attack_version: str
    threshold: float
    abstained: int = 0  # candidates that fell below threshold
    suppressed: list[Suppressed] = field(default_factory=list)

    @property
    def tactics_covered(self) -> list[str]:
        seen: list[str] = []
        for f in self.findings:
            for t in f.technique.tactics:
                if t not in seen:
                    seen.append(t)
        return seen

    def by_band(self, band: Band) -> list[Finding]:
        return [f for f in self.findings if f.band is band]


class _Retriever:
    """Two BM25 indexes over the technique corpus: names, and body text."""

    def __init__(self, index: AttackIndex) -> None:
        self.index = index
        self.name_bm25 = BM25()
        self.body_bm25 = BM25()
        for tid, tech in index.techniques.items():
            name_tokens = tokenize(f"{tech.name} {tech.tactic_label}")
            body_tokens = tokenize(
                f"{tech.name} {tech.description} {tech.detection}",
                drop_boilerplate=True,
            )
            self.name_bm25.add(tid, name_tokens)
            self.body_bm25.add(tid, body_tokens)
        self.name_bm25.finalize()
        self.body_bm25.finalize()

    def candidates(self, tokens: list[str], depth: int) -> list[tuple[str, float]]:
        """Blended, ceiling-normalized retrieval scores in [0, 1]."""
        if not tokens:
            return []
        name_raw = self.name_bm25.score(tokens)
        body_raw = self.body_bm25.score(tokens)
        name_ceil = self.name_bm25.self_score_ceiling(tokens) or 1.0
        body_ceil = self.body_bm25.self_score_ceiling(tokens) or 1.0
        overlap = self.body_bm25.matched_terms(tokens)
        name_overlap = self.name_bm25.matched_terms(tokens)

        blended: dict[str, float] = {}
        for tid in set(name_raw) | set(body_raw):
            n = min(1.0, name_raw.get(tid, 0.0) / name_ceil)
            b = min(1.0, body_raw.get(tid, 0.0) / body_ceil)
            score = W_NAME * n + W_BODY * b
            shared = max(overlap.get(tid, 0), name_overlap.get(tid, 0))
            blended[tid] = score * _overlap_factor(shared)

        ranked = sorted(blended.items(), key=lambda kv: -kv[1])
        return ranked[:depth]


@lru_cache(maxsize=2)
def _retriever(index_path: str | None) -> _Retriever:
    return _Retriever(cached_index(index_path))


def map_report(
    text: str,
    *,
    source_name: str = "report",
    index_path: str | Path | None = None,
    threshold: float = THRESHOLD,
    candidate_depth: int = CANDIDATE_DEPTH,
    include_implied_parents: bool = True,
) -> MappingResult:
    """Map a threat report to ATT&CK techniques with span-level citations."""
    key = str(index_path) if index_path else None
    index = cached_index(key)
    retriever = _retriever(key)
    matcher = _entity_matcher(key)

    spans = split_sentences(text)
    entity_hits = matcher.find(text)

    # Entity mentions corroborate within their own sentence, and — more weakly —
    # anywhere in the document, since reports routinely name the tool in one
    # paragraph and describe its behavior in the next.
    doc_entity_support: dict[str, list[EntityHit]] = {}
    for hit in entity_hits:
        ent = index.entities[hit.entity_id]
        for tid in ent.techniques:
            doc_entity_support.setdefault(tid, []).append(hit)

    per_span: list[list[Assessment]] = []
    abstained = 0

    suppressed: list[Suppressed] = []

    for span in spans:
        # Headings are kept in the span list (the scope detector reads them) but
        # never produce findings of their own.
        if span.is_heading:
            per_span.append([])
            continue

        evidence_by_tid: dict[str, list[Evidence]] = {}

        # Scope of the span as a whole, used for retrieval evidence (which has no
        # position finer than the sentence) and as the default for the span.
        span_scope = classify(
            text,
            span.start,
            span.end,
            sentence_start=span.start,
            sentence_end=span.end,
        )

        for cue in find_cues(span.text):
            abs_start = span.start + cue.start
            abs_end = span.start + cue.end
            mark = classify(
                text,
                abs_start,
                abs_end,
                sentence_start=span.start,
                sentence_end=span.end,
            )
            if mark is not None and mark.suppresses:
                suppressed.append(
                    Suppressed(
                        technique_id=cue.technique_id,
                        technique_name=index.techniques[cue.technique_id].name
                        if cue.technique_id in index.techniques
                        else cue.technique_id,
                        scope=mark.scope,
                        trigger=mark.trigger,
                        quote=span.snippet(180),
                        span_index=span.index,
                    )
                )
                continue
            evidence_by_tid.setdefault(cue.technique_id, []).append(
                Evidence(
                    kind="cue",
                    signal=cue.strength,
                    detail=f'cue phrase "{cue.phrase}"',
                    start=abs_start,
                    end=abs_end,
                    quote=cue.matched_text,
                )
            )

        # Retrieval evidence inherits the span's scope. An advisory or negated
        # sentence should not contribute findings through the back door.
        if span_scope is None or not span_scope.suppresses:
            tokens = tokenize(span.text, drop_boilerplate=True)
            for tid, ratio in retriever.candidates(tokens, candidate_depth):
                if ratio <= 0.0:
                    continue
                tech = index.techniques[tid]
                evidence_by_tid.setdefault(tid, []).append(
                    Evidence(
                        kind="lexical",
                        signal=ratio,
                        detail=f"retrieval match on “{tech.name}” (score {ratio:.2f})",
                        start=span.start,
                        end=span.end,
                    )
                )

        span_entities = [
            h for h in entity_hits if span.start <= h.start < span.end
        ]
        for tid in list(evidence_by_tid):
            local = [
                h
                for h in span_entities
                if tid in index.entities[h.entity_id].techniques
            ]
            pool = local or doc_entity_support.get(tid, [])
            if not pool:
                continue
            best = max(pool, key=lambda h: h.specificity)
            # Document-scope corroboration is weaker than same-sentence.
            scale = 1.0 if local else 0.45
            evidence_by_tid[tid].append(
                Evidence(
                    kind="entity",
                    signal=best.specificity * scale,
                    detail=(
                        f"{best.name} ({best.kind}, {best.entity_id}) is documented "
                        f"for this technique"
                        + ("" if local else " and is named elsewhere in the report")
                    ),
                    start=best.start,
                    end=best.end,
                    quote=best.matched_text,
                )
            )

        assessments: list[Assessment] = []
        for tid, evidence in evidence_by_tid.items():
            kept = combine(evidence)
            if not kept:
                continue
            assessment = Assessment(
                technique_id=tid, span_index=span.index, evidence=kept
            )
            if assessment.confidence < threshold:
                abstained += 1
                continue
            assessments.append(assessment)
        per_span.append(assessments)

    # Aggregate to the document level.
    grouped: dict[str, list[Assessment]] = {}
    for assessments in per_span:
        for a in assessments:
            grouped.setdefault(a.technique_id, []).append(a)

    findings: list[Finding] = []
    for tid, assessments in grouped.items():
        confidence = dampen_repeats([a.confidence for a in assessments])
        findings.append(
            Finding(
                technique=index.techniques[tid],
                confidence=confidence,
                band=Band.of(confidence),
                assessments=assessments,
            )
        )

    findings = _suppress_weaker_siblings(findings, index)
    findings = _suppress_redundant_parents(findings, index)
    if include_implied_parents:
        findings.extend(_implied_parents(findings, index))

    findings.sort(key=lambda f: (-f.confidence, f.technique_id))

    return MappingResult(
        source_name=source_name,
        text=text,
        spans=spans,
        findings=findings,
        entity_hits=entity_hits,
        attack_version=index.attack_version,
        threshold=threshold,
        abstained=abstained,
        suppressed=suppressed,
    )


def _suppress_weaker_siblings(
    findings: list[Finding], index: AttackIndex
) -> list[Finding]:
    """Drop a lexical-only sub-technique when a sibling has real cue evidence.

    ATT&CK sub-techniques under one parent are near-synonyms in a bag-of-words
    sense: "Command and control was conducted over DNS" retrieves T1071.001 (Web
    Protocols) almost as strongly as T1071.004 (DNS), because both descriptions
    are full of protocol and C2 vocabulary. When one sibling is supported by a
    matched behavioral phrase and the other only by retrieval, the retrieval hit
    is the same observation attaching to the wrong sibling — not a second finding.
    """
    cue_backed_parents: set[str] = set()
    for f in findings:
        if any(e.kind == "cue" for a in f.assessments for e in a.evidence):
            root = f.technique.parent or f.technique_id
            cue_backed_parents.add(root)

    kept: list[Finding] = []
    for f in findings:
        root = f.technique.parent or f.technique_id
        lexical_only = all(
            e.kind == "lexical" for a in f.assessments for e in a.evidence
        )
        if lexical_only and f.technique.parent and root in cue_backed_parents:
            continue
        kept.append(f)
    return kept


def _suppress_redundant_parents(
    findings: list[Finding], index: AttackIndex
) -> list[Finding]:
    """Drop a parent technique when a child was matched at least as confidently.

    ATT&CK convention is to report at the most specific level supported. Emitting
    both T1003 and T1003.001 for the same sentence double-counts one observation.
    """
    by_id = {f.technique_id: f for f in findings}
    drop: set[str] = set()
    for f in findings:
        parent_id = f.technique.parent
        if not parent_id or parent_id not in by_id:
            continue
        parent = by_id[parent_id]
        if parent.confidence > f.confidence:
            continue
        # Compare the character regions the evidence points at, not the sentences
        # containing them. Sentence-level comparison conflates independent
        # observations that happen to share a sentence: "disabled Windows Defender,
        # cleared the Windows event logs, and deleted volume shadow copies" is one
        # sentence supporting T1685 and its child T1685.005 through different
        # phrases, and the parent is a real finding rather than a restatement.
        if _regions(parent) <= _regions(f):
            drop.add(parent_id)
    return [f for f in findings if f.technique_id not in drop]


def _regions(finding: Finding) -> set[tuple[int, int]]:
    """Character regions of a finding's cue evidence.

    Retrieval evidence is excluded because its region is the whole sentence, which
    would swallow every cue region in that sentence and make the comparison
    meaningless.
    """
    return {
        (e.start, e.end)
        for a in finding.assessments
        for e in a.evidence
        if e.kind == "cue" and e.start is not None and e.end is not None
    }


def _implied_parents(findings: list[Finding], index: AttackIndex) -> list[Finding]:
    """Add parent techniques implied by a confident sub-technique match.

    Marked `implied_by` and excluded from precision/recall scoring, because they
    are an inference from another finding rather than an observation in the text.
    """
    present = {f.technique_id for f in findings}
    out: list[Finding] = []
    for f in sorted(findings, key=lambda x: -x.confidence):
        parent_id = f.technique.parent
        if not parent_id or parent_id in present:
            continue
        parent = index.techniques.get(parent_id)
        if parent is None:
            continue
        present.add(parent_id)
        out.append(
            Finding(
                technique=parent,
                confidence=f.confidence,
                band=Band.of(f.confidence),
                assessments=f.assessments,
                implied_by=f.technique_id,
            )
        )
    return out


@lru_cache(maxsize=2)
def _entity_matcher(index_path: str | None) -> EntityMatcher:
    return EntityMatcher(cached_index(index_path))
