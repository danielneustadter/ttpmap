"""Evaluation harness: measure the mapper against labeled fixtures.

Reports two metric families, because either alone is misleading:

* **Exact** — the predicted ATT&CK ID equals the labeled ID. Strict, and the one
  that matters if the output feeds a Navigator layer or a detection backlog.
* **Rollup** — a prediction counts if it matches at the parent-technique level.
  Standard practice in ATT&CK mapping evaluation, because "T1053.003 Cron" vs
  "T1053.005 Scheduled Task" is a materially smaller error than missing
  scheduled-task persistence altogether, and exact-match scoring flattens that
  distinction.

Implied parents (findings inferred from a confident sub-technique rather than
observed in the text) are excluded from both. Counting them would inflate recall
with predictions the tool derived from its own output.

Control documents — fixtures with an empty `expected` — are scored separately as a
false-positive rate. Averaging them into precision would let a mapper that stays
quiet on real reports look good, and the interesting question for a control is
simply: how many findings did it invent?
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .pipeline import MappingResult, map_report
from .score import THRESHOLD, Band

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"
LABELS_PATH = FIXTURE_DIR / "labels.json"


def parent_of(tid: str) -> str:
    return tid.split(".")[0]


@dataclass
class DocScore:
    name: str
    is_control: bool
    predicted: set[str]
    expected: set[str]
    must_not: set[str]
    violations: set[str] = field(default_factory=set)
    suppressed_count: int = 0

    # -- exact -----------------------------------------------------------
    @property
    def true_positives(self) -> set[str]:
        return self.predicted & self.expected

    @property
    def false_positives(self) -> set[str]:
        return self.predicted - self.expected

    @property
    def false_negatives(self) -> set[str]:
        return self.expected - self.predicted

    # -- rollup ----------------------------------------------------------
    @property
    def predicted_roots(self) -> set[str]:
        return {parent_of(t) for t in self.predicted}

    @property
    def expected_roots(self) -> set[str]:
        return {parent_of(t) for t in self.expected}

    @property
    def rollup_tp(self) -> set[str]:
        return self.predicted_roots & self.expected_roots

    def precision(self, rollup: bool = False) -> float:
        pred = self.predicted_roots if rollup else self.predicted
        tp = self.rollup_tp if rollup else self.true_positives
        return len(tp) / len(pred) if pred else 0.0

    def recall(self, rollup: bool = False) -> float:
        exp = self.expected_roots if rollup else self.expected
        tp = self.rollup_tp if rollup else self.true_positives
        return len(tp) / len(exp) if exp else 0.0

    def f1(self, rollup: bool = False) -> float:
        p, r = self.precision(rollup), self.recall(rollup)
        return (2 * p * r / (p + r)) if (p + r) else 0.0


@dataclass
class EvalReport:
    docs: list[DocScore]
    threshold: float
    attack_version: str
    min_band: Band | None = None

    @property
    def scored(self) -> list[DocScore]:
        """Documents with real expected sets — the ones precision/recall apply to."""
        return [d for d in self.docs if not d.is_control]

    @property
    def controls(self) -> list[DocScore]:
        return [d for d in self.docs if d.is_control]

    def micro(self, rollup: bool = False) -> tuple[float, float, float]:
        """Pooled precision/recall/F1 across scored documents.

        Micro rather than macro: pooling counts weights each document by how much
        it actually contains, so a fixture with 21 labels is not given the same
        say as one with 5.
        """
        tp = fp = fn = 0
        for d in self.scored:
            if rollup:
                p, e = d.predicted_roots, d.expected_roots
            else:
                p, e = d.predicted, d.expected
            tp += len(p & e)
            fp += len(p - e)
            fn += len(e - p)
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        return precision, recall, f1

    @property
    def control_false_positives(self) -> int:
        return sum(len(d.predicted) for d in self.controls)

    @property
    def violations(self) -> list[tuple[str, str]]:
        """(document, technique) pairs that appeared despite being in must_not."""
        return [(d.name, t) for d in self.docs for t in sorted(d.violations)]

    def format_text(self) -> str:
        lines: list[str] = []
        lines.append(f"ttpmap evaluation — ATT&CK v{self.attack_version}")
        band = self.min_band.value if self.min_band else "all"
        lines.append(f"threshold={self.threshold:.2f}  min_band={band}")
        lines.append("")
        header = (
            f"{'document':<22} {'TP':>3} {'FP':>3} {'FN':>3} "
            f"{'prec':>6} {'rec':>6} {'F1':>6}  {'rollup F1':>9}"
        )
        lines.append(header)
        lines.append("-" * len(header))
        for d in self.scored:
            lines.append(
                f"{d.name:<22} {len(d.true_positives):>3} {len(d.false_positives):>3} "
                f"{len(d.false_negatives):>3} {d.precision():>6.2f} {d.recall():>6.2f} "
                f"{d.f1():>6.2f}  {d.f1(rollup=True):>9.2f}"
            )
        p, r, f = self.micro()
        rp, rr, rf = self.micro(rollup=True)
        lines.append("-" * len(header))
        lines.append(
            f"{'MICRO (exact)':<22} {'':>3} {'':>3} {'':>3} "
            f"{p:>6.2f} {r:>6.2f} {f:>6.2f}"
        )
        lines.append(
            f"{'MICRO (rollup)':<22} {'':>3} {'':>3} {'':>3} "
            f"{rp:>6.2f} {rr:>6.2f} {rf:>6.2f}"
        )
        lines.append("")
        lines.append("Control documents (expected: no findings)")
        for d in self.controls:
            status = "clean" if not d.predicted else f"{len(d.predicted)} false positive(s)"
            lines.append(
                f"  {d.name:<22} {status:<24} suppressed {d.suppressed_count}"
            )
            for t in sorted(d.predicted):
                lines.append(f"      + {t}")
        lines.append("")
        if self.violations:
            lines.append("must_not VIOLATIONS (each is an error):")
            for doc, t in self.violations:
                lines.append(f"  {doc}: {t}")
        else:
            lines.append("must_not violations: none")
        return "\n".join(lines)

    def to_dict(self) -> dict:
        p, r, f = self.micro()
        rp, rr, rf = self.micro(rollup=True)
        return {
            "attack_version": self.attack_version,
            "threshold": self.threshold,
            "min_band": self.min_band.value if self.min_band else None,
            "micro_exact": {"precision": p, "recall": r, "f1": f},
            "micro_rollup": {"precision": rp, "recall": rr, "f1": rf},
            "control_false_positives": self.control_false_positives,
            "must_not_violations": [
                {"document": d, "technique": t} for d, t in self.violations
            ],
            "documents": [
                {
                    "name": d.name,
                    "is_control": d.is_control,
                    "precision": d.precision(),
                    "recall": d.recall(),
                    "f1": d.f1(),
                    "rollup_f1": d.f1(rollup=True),
                    "true_positives": sorted(d.true_positives),
                    "false_positives": sorted(d.false_positives),
                    "false_negatives": sorted(d.false_negatives),
                    "violations": sorted(d.violations),
                }
                for d in self.docs
            ],
        }


def _predicted_ids(result: MappingResult, min_band: Band | None) -> set[str]:
    order = {Band.LOW: 0, Band.MODERATE: 1, Band.HIGH: 2}
    floor = order[min_band] if min_band else -1
    return {
        f.technique_id
        for f in result.findings
        if f.implied_by is None and order[f.band] >= floor
    }


def run(
    *,
    fixture_dir: Path | None = None,
    labels_path: Path | None = None,
    threshold: float = THRESHOLD,
    min_band: Band | None = None,
    index_path: Path | None = None,
) -> EvalReport:
    fixture_dir = fixture_dir or FIXTURE_DIR
    labels = json.loads((labels_path or LABELS_PATH).read_text(encoding="utf-8"))

    docs: list[DocScore] = []
    attack_version = "unknown"

    for name, spec in labels.items():
        if name.startswith("_"):
            continue
        path = fixture_dir / f"{name}.md"
        if not path.exists():
            raise FileNotFoundError(f"fixture referenced in labels is missing: {path}")
        result = map_report(
            path.read_text(encoding="utf-8"),
            source_name=name,
            threshold=threshold,
            index_path=index_path,
        )
        attack_version = result.attack_version
        predicted = _predicted_ids(result, min_band)
        expected = set(spec.get("expected", []))
        must_not = set(spec.get("must_not", []))
        docs.append(
            DocScore(
                name=name,
                is_control=not expected,
                predicted=predicted,
                expected=expected,
                must_not=must_not,
                violations=predicted & must_not,
                suppressed_count=len(result.suppressed),
            )
        )

    return EvalReport(
        docs=docs,
        threshold=threshold,
        attack_version=attack_version,
        min_band=min_band,
    )
