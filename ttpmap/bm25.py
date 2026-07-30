"""Okapi BM25 over the technique corpus — stdlib only, deterministic.

Written out longhand rather than pulled from a library so the whole tool stays
dependency-free and installable into an air-gapped enclave from a single copy.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from dataclasses import dataclass, field

K1 = 1.2
B = 0.75


@dataclass
class BM25:
    """A scored inverted index over a fixed document set."""

    k1: float = K1
    b: float = B
    doc_ids: list[str] = field(default_factory=list)
    doc_len: dict[str, int] = field(default_factory=dict)
    postings: dict[str, dict[str, int]] = field(
        default_factory=lambda: defaultdict(dict)
    )
    avg_len: float = 0.0
    _idf: dict[str, float] = field(default_factory=dict, repr=False)

    def add(self, doc_id: str, tokens: list[str]) -> None:
        self.doc_ids.append(doc_id)
        self.doc_len[doc_id] = len(tokens)
        for term, freq in Counter(tokens).items():
            self.postings[term][doc_id] = freq

    def finalize(self) -> None:
        n = len(self.doc_ids)
        self.avg_len = (sum(self.doc_len.values()) / n) if n else 0.0
        # BM25+ style IDF floor: keeps terms present in >half the corpus from
        # going negative and subtracting score from otherwise-good matches.
        for term, posting in self.postings.items():
            df = len(posting)
            self._idf[term] = max(
                math.log(1.0 + (n - df + 0.5) / (df + 0.5)),
                0.0,
            )

    def idf(self, term: str) -> float:
        return self._idf.get(term, 0.0)

    def score(self, query_tokens: list[str]) -> dict[str, float]:
        """Raw BM25 scores for documents sharing at least one query term."""
        scores: dict[str, float] = defaultdict(float)
        if not self.avg_len:
            return {}
        for term in set(query_tokens):
            idf = self._idf.get(term)
            if not idf:
                continue
            for doc_id, freq in self.postings[term].items():
                norm = 1.0 - self.b + self.b * (self.doc_len[doc_id] / self.avg_len)
                scores[doc_id] += idf * (freq * (self.k1 + 1.0)) / (
                    freq + self.k1 * norm
                )
        return dict(scores)

    def matched_terms(self, query_tokens: list[str]) -> dict[str, int]:
        """How many distinct query terms each document actually contains.

        The ceiling-normalized score alone cannot distinguish "this sentence
        shares five substantive terms with the technique" from "this sentence
        shares one rare word with it". A short sentence containing a single
        high-IDF term scores near the ceiling and looks like a strong match — which
        is how a maintenance report's "The vendor has committed to a release"
        becomes a finding for "Threat Intel Vendors". Callers use this count to
        require real overlap before trusting retrieval.
        """
        counts: dict[str, int] = defaultdict(int)
        for term in set(query_tokens):
            if term not in self._idf or not self._idf[term]:
                continue
            for doc_id in self.postings[term]:
                counts[doc_id] += 1
        return dict(counts)

    def self_score_ceiling(self, query_tokens: list[str]) -> float:
        """Best score a document could get if it contained every query term once.

        Used to turn raw BM25 into a bounded 0..1 ratio. Absolute BM25 values
        drift with corpus and query length, so thresholds set against raw scores
        do not transfer between reports; a ratio against this ceiling does.
        """
        if not self.avg_len:
            return 0.0
        total = 0.0
        for term in set(query_tokens):
            idf = self._idf.get(term, 0.0)
            total += idf * (self.k1 + 1.0) / (1.0 + self.k1)
        return total
