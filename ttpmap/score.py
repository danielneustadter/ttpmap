"""Evidence combination and confidence bands.

Design constraints, in priority order:

1. **Explainable.** Every number a user sees must decompose into the specific
   pieces of evidence that produced it. No opaque weights.
2. **Bounded and monotone.** More independent evidence never lowers confidence,
   and nothing ever reaches certainty.
3. **Abstains.** Weak evidence produces no mapping rather than a low-confidence
   guess. In an analytic workflow a false positive costs an analyst more than a
   miss, because it has to be run down before it can be dismissed.

The combiner is a noisy-OR over independent evidence:

    confidence = 1 - Π (1 - wᵢ · sᵢ)

where sᵢ is a signal in [0,1] and wᵢ its channel weight. Noisy-OR is used rather
than a logistic regression because there is no labeled corpus large enough to fit
one honestly — a fitted model here would be false precision. The weights below
are stated judgments, and the eval harness measures what they actually buy.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

# Channel weights. A cue is trusted nearly at face value.
#
# W_LEXICAL is set so that retrieval alone clears THRESHOLD only at a ratio of
# 0.35/0.42 ≈ 0.83, which in practice means the sentence nearly restates the
# technique's name. That is intentional rather than a loophole: it is the only
# path by which a technique outside the gazetteer's ~80-technique coverage can
# ever be found. Weaker retrieval scores need corroboration from another channel.
W_CUE = 1.00
W_LEXICAL = 0.42
W_ENTITY = 0.50

# Reporting thresholds.
THRESHOLD = 0.35
BAND_HIGH = 0.75
BAND_MODERATE = 0.50


class Band(str, Enum):
    """Match-confidence bands.

    Deliberately *not* the ICD 203 probability lexicon. ICD 203 words express an
    analyst's judgment about what is true in the world; these express a tool's
    confidence that a passage describes a technique. Conflating the two is the
    exact error ICD 203 exists to prevent, so the vocabularies stay separate.
    """

    HIGH = "high"
    MODERATE = "moderate"
    LOW = "low"

    @classmethod
    def of(cls, confidence: float) -> "Band":
        if confidence >= BAND_HIGH:
            return cls.HIGH
        if confidence >= BAND_MODERATE:
            return cls.MODERATE
        return cls.LOW


@dataclass(frozen=True)
class Evidence:
    """One reason a technique was proposed for a span."""

    kind: str  # "cue" | "lexical" | "entity"
    signal: float  # 0..1 before channel weighting
    detail: str  # human-readable justification
    start: int | None = None
    end: int | None = None
    quote: str = ""

    @property
    def weight(self) -> float:
        return {"cue": W_CUE, "lexical": W_LEXICAL, "entity": W_ENTITY}[self.kind]

    @property
    def contribution(self) -> float:
        return max(0.0, min(1.0, self.weight * self.signal))


@dataclass
class Assessment:
    """A proposed technique for one span, with everything behind it."""

    technique_id: str
    span_index: int
    evidence: list[Evidence] = field(default_factory=list)

    @property
    def confidence(self) -> float:
        return noisy_or(e.contribution for e in self.evidence)

    @property
    def band(self) -> Band:
        return Band.of(self.confidence)

    @property
    def kinds(self) -> set[str]:
        return {e.kind for e in self.evidence}

    @property
    def corroborated(self) -> bool:
        """Backed by more than one independent channel."""
        return len(self.kinds) > 1


# No amount of stacked evidence should render as certainty. Several conclusive
# cues in one sentence saturate the noisy-OR to ~1.0, which would display as
# "1.00" and overclaim what a lexical matcher can know.
CEILING = 0.99


def noisy_or(contributions) -> float:
    """1 - Π(1 - c), capped below certainty. Monotone, order-independent."""
    product = 1.0
    for c in contributions:
        product *= 1.0 - max(0.0, min(0.999, c))
    return min(CEILING, 1.0 - product)


def combine(evidence: list[Evidence]) -> list[Evidence]:
    """Apply the corroboration-only rule to entity evidence.

    An entity mention may raise confidence in a technique that some other channel
    already proposed, but may never propose one by itself. Without this rule,
    naming a threat group would emit that group's entire documented technique
    list as findings — the single most common way these tools mislead.
    """
    kinds = {e.kind for e in evidence}
    if kinds == {"entity"}:
        return []
    return evidence


def dampen_repeats(confidences: list[float], decay: float = 0.55) -> float:
    """Aggregate a technique's per-span confidences into a document confidence.

    Repeated mentions do corroborate, but ten paraphrases of one sentence are not
    ten independent observations. Contributions are sorted high-to-low and each
    successive one is geometrically discounted, so restating a finding cannot
    inflate it toward certainty.
    """
    ordered = sorted(confidences, reverse=True)
    return noisy_or(c * (decay**i) for i, c in enumerate(ordered))
