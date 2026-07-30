# ttpmap

Maps threat-report prose to MITRE ATT&CK® techniques. Every mapping carries the
exact sentence that produced it, the evidence that justified it, and a confidence
score — and the tool abstains instead of guessing.

Zero runtime dependencies, fully offline, deterministic. Pinned to **ATT&CK v19.1**
(697 techniques, 991 software/group entities).

```bash
python -m ttpmap.cli map report.md -f html -o report.html
```

![Findings with cited spans](docs/screenshots/report-findings.png)

---

## Why this is not just keyword matching

Automated ATT&CK mapping has a characteristic failure mode: it produces a long,
confident list of techniques, a third of which the report never claimed happened.
Three things cause almost all of it, and each has an explicit countermeasure here.

**1. Negated, hypothetical, and advisory text reads exactly like affirmative text.**

To a bag-of-words matcher these are indistinguishable:

| Sentence | Naive mapper | ttpmap |
|---|---|---|
| "The operator moved laterally over RDP." | T1021.001 | T1021.001 ✅ |
| "We found no evidence of lateral movement over RDP." | T1021.001 ❌ | *suppressed — negated* |
| "Exposed RDP could allow an attacker to obtain access." | T1021.001 ❌ | *suppressed — hypothetical* |
| "Recommendation: disable RDP at the perimeter." | T1021.001 ❌ | *suppressed — advisory* |

An IR report's Recommendations section is the single highest-yield source of false
findings in the entire document, because it names a dozen techniques in
imperative mood with no per-sentence negation to catch. `ttpmap` resolves scope at
the clause level and treats a section heading like `## Recommendations` as
governing everything under it.

Suppressed matches are *shown*, not silently dropped — an analyst needs to see
what the tool declined to map to trust what it did map:

![Suppressed matches with triggers](docs/screenshots/report-suppressed.png)

**2. Naming an actor is not describing its behavior.**

MITRE documents ~100 techniques for APT29. A tool that expands a group mention
into that list produces an impressive heatmap of things the report never said.
Here, entity mentions are *corroborating* evidence only — they can raise
confidence in a technique another channel already proposed, never propose one
alone ([`entities.py`](ttpmap/entities.py), [`score.py`](ttpmap/score.py)).

**3. A blocked technique is still an attempted technique.**

"The phishing attachment was blocked by the mail gateway" describes an *outcome*,
not an absence — the adversary used T1566.001 and a control defeated it. Threat
intel maps attempted behavior, so `ttpmap` deliberately does **not** treat
"was blocked", "was quarantined", or "attempt failed" as negation. Absence of
evidence and evidence of a blocked attempt are different claims
([`negation.py`](ttpmap/negation.py)).

---

## How it works

```
report text
   │
   ├─ segment into sentences, preserving exact character offsets
   │     (offsets are load-bearing — a mapping is only auditable if you can
   │      highlight the sentence that produced it)
   │
   ├─ three independent evidence channels, per sentence:
   │     cue      — 357 curated behavioral phrases across 89 techniques
   │     lexical  — BM25 over technique names + descriptions + detection text
   │     entity   — software/group mentions → techniques MITRE documents for them
   │
   ├─ scope filter: drop matches in negated / hypothetical / advisory clauses
   │
   ├─ combine via noisy-OR, damp restatements, resolve parent/child overlap
   │
   └─ abstain below threshold → findings with citations, confidence, and bands
```

### The scoring model

Confidence combines independent evidence as `1 − Π(1 − wᵢ·sᵢ)` — bounded,
monotone, order-independent, and capped at 0.99 so nothing ever renders as
certainty.

Weights (`W_CUE = 1.00`, `W_LEXICAL = 0.42`, `W_ENTITY = 0.50`) are **stated
judgments, not fitted parameters**. There is no labeled corpus here large enough
to fit a model honestly, and a logistic regression trained on eight documents
would be false precision wearing a lab coat. The eval harness measures what the
weights actually buy.

One consequence worth stating plainly: with a 0.35 threshold, retrieval alone
clears the bar only at a normalized score ≥ 0.83 — meaning the sentence nearly
restates the technique's name. That is the only path by which a technique *outside*
the gazetteer's 89 can be found, so it is deliberate rather than a loophole.

### Confidence bands are not ICD 203 language

The bands are `high` / `moderate` / `low`, and they describe **match confidence** —
how strongly the text supports this technique. They are deliberately *not* the
ICD 203 probability lexicon ("likely", "almost certain"), because those words
express an analyst's judgment about what is true in the world. Conflating a tool's
string-matching confidence with an analytic probability judgment is precisely the
error ICD 203 exists to prevent, so the two vocabularies stay separate.

---

## Performance

Two evaluation sets. **Read both numbers, and trust the second one.**

### Tuned set — 7 documents, 61 labels

| Document | P | R | F1 |
|---|---|---|---|
| ransomware-midmarket | 1.00 | 1.00 | 1.00 |
| espionage-vague | 1.00 | 1.00 | 1.00 |
| cloud-identity | 1.00 | 1.00 | 1.00 |
| webshell-linux | 1.00 | 1.00 | 1.00 |
| negation-drill | 1.00 | 1.00 | 1.00 |
| **micro (exact)** | **1.00** | **1.00** | **1.00** |
| *benign-itops* (control) | — | — | 0 false positives |
| *advisory-heavy* (control) | — | — | 0 false positives, 9 suppressed |

**This 1.00 is not a performance claim.** I wrote these fixtures, then iterated
the gazetteer and matching rules against them until the failures went away. It
measures fit to its own training data. It is a **regression suite** — its job is to
fail loudly when a change breaks something that used to work.

### Held-out set — 2 documents, 26 labels

Written *after* the matcher was frozen, in two registers absent from the tuned set
(vendor malware analysis in present tense; joint advisory in present perfect).
Scored once. Nothing was changed in response.

| | P | R | F1 |
|---|---|---|---|
| exact | **0.95** | **0.77** | **0.85** |
| parent-rollup | 1.00 | 0.77 | 0.87 |

Zero `must_not` violations. **This is the honest number**, and the 1.00 → 0.85 gap
is the real measure of how much the tuned set overstates things.

The six held-out misses, unfixed on purpose:

| Missed | Why |
|---|---|
| T1204.001, T1218 | Outside gazetteer coverage — a known, bounded limit |
| T1113 | "taking screenshots" vs. cue "took screenshots" — **the stemmer cannot handle irregular verbs** (`took`/`taking`) |
| T1518.001 | "identifies which antivirus product is installed" vs. cue "checked which antivirus was running" |
| T1071.001 | "Command and control is HTTPS to a hard-coded domain" — no `c2` token present |
| T1566.001 | "email masquerading as a shipping notification" with an ISO attachment — delivery described without attachment vocabulary |

Every one is a paraphrase gap, which is the honest characterization of what a
curated-cue system does and does not generalize over.

---

## Install and use

Requires Python 3.10+. No dependencies.

```bash
git clone https://github.com/danielneustadter/ttpmap
cd ttpmap
pip install -e .
```

The derived ATT&CK index (1.4 MB) is committed, so it works offline on clone. To
rebuild from upstream:

```bash
python scripts/build_index.py --download
```

### CLI

```bash
ttpmap map report.md                       # text summary with citations
ttpmap map report.md -f html -o out.html   # standalone HTML report
ttpmap map report.md -f navigator          # ATT&CK Navigator layer JSON
ttpmap map report.md -f json               # structured output with offsets
ttpmap map - < report.txt                  # stdin
ttpmap map report.md --min-band high       # only high-confidence findings
ttpmap eval --strict                       # score against labeled fixtures
ttpmap info                                # index and gazetteer stats
```

`--strict` exits non-zero if any `must_not` technique appears or any control
document produces a finding. That is the CI gate.

### Library

```python
from ttpmap import map_report

result = map_report(open("report.md").read())

for finding in result.findings:
    if finding.implied_by:
        continue
    print(f"{finding.confidence:.2f} {finding.technique_id} {finding.technique.name}")
    for span, evidence in finding.citations(result.spans):
        print(f'   "{span.snippet()}"  [chars {span.start}-{span.end}]')
        for e in evidence:
            print(f"     - {e.detail}")
```

### Optional local-LLM pass

```bash
ttpmap map report.md --llm --llm-model llama3.1:8b
```

Off by default. It **audits** the deterministic findings rather than generating
them — a model asked to emit ATT&CK IDs from prose invents plausible ones, which
is the exact failure this tool exists to avoid. As a filter it can only *remove*
findings, so a hallucination costs recall instead of injecting a fabrication. It
runs against local Ollama only (no cloud, no API keys), every quote it cites is
verified against the source text, and any failure falls back to the deterministic
result. It trades recall for precision, which is why it is opt-in.

---

## Limitations

Stated plainly, because a mapper whose limits you don't know is not usable for
analysis.

- **Coverage is partial by design.** 89 of 697 techniques have curated cues. The
  other 608 are reachable only through retrieval, which in practice means only
  when a sentence nearly restates the technique name. Recall on techniques
  outside the gazetteer is low and should be assumed low.
- **Paraphrase is the main failure mode.** See the held-out misses above. Cues
  encode specific phrasings; genuinely novel wording is missed.
- **Irregular verbs defeat the stemmer.** It is a light suffix normalizer, not a
  lemmatizer. `took`/`taking`, `wrote`/`written`, `ran`/`running` do not converge.
- **Scope detection is lexical, not syntactic.** There is no parser. It resolves
  clause boundaries with regex and trigger lists, and will miss negation
  constructions it has no trigger for — particularly multi-sentence framing
  ("The following did not occur. First, ...").
- **English only.**
- **Version-pinned.** ATT&CK renumbers techniques between releases: v19 split
  Defense Evasion into Stealth and Defense Impairment, moving T1562 to
  T1685/T1686/T1687 and T1070.001 to T1685.005. Cue IDs are validated against the
  loaded index by a test, so a version bump fails loudly rather than silently
  emitting dead IDs.
- **Not a benchmark result.** Neither eval set is independently labeled. Real
  validation needs public reports labeled by someone other than the author, and
  the numbers above should be read as an upper bound.
- **Findings are candidates, not conclusions.** Output is for analyst review. The
  tool proposes; a human decides.

## Design notes

- **No dependencies, and that is a feature.** BM25, stemming, and sentence
  segmentation are implemented against the standard library so the tool installs
  into an offline enclave from one copy of the repo. Deterministic decoding and no
  network calls also mean the same report always produces the same output — a
  precondition for citing it.
- **The gazetteer is data, in version control.** Domain judgment lives in a
  reviewable table ([`gazetteer.py`](ttpmap/gazetteer.py)) that can be argued with
  in a pull request, rather than inside model weights.
- **Tests encode the bugs.** `tests/test_gazetteer.py` fails if a cue references a
  technique ID absent from the loaded index, or if a multi-word cue silently
  collapses to one token after stopword removal — both errors that shipped during
  development. `"beaconed to"` reduced to `"beacon"` and matched "Beacon intervals
  were long."

## Repository layout

```
ttpmap/
  attack.py      ATT&CK index loading
  text.py        segmentation, tokenization, stemming (offset-preserving)
  bm25.py        Okapi BM25, stdlib only
  gazetteer.py   357 curated behavioral cues across 89 techniques
  entities.py    software/group detection, ambiguity filtering
  negation.py    negated / hypothetical / advisory scope resolution
  score.py       noisy-OR evidence combination, confidence bands
  pipeline.py    orchestration, parent/child resolution
  evaluate.py    precision/recall/F1 + control false-positive rate
  render.py      text, JSON, HTML, Navigator layer output
  llm.py         optional local-LLM audit pass
fixtures/        7 labeled synthetic reports + 2 held-out
scripts/         index builder
```

## Data and licensing

Code is Apache-2.0. ATT&CK® is a registered trademark of The MITRE Corporation;
technique data is redistributed under the
[ATT&CK Terms of Use](https://attack.mitre.org/resources/terms-of-use/).

**All fixtures are fictional.** Every organization, actor, indicator, hash, and
timestamp in `fixtures/` was invented for testing. No real incident data, no
customer data, and no copyrighted vendor reporting appears anywhere in this
repository.
