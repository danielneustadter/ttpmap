"""Optional local-LLM verification pass. Off by default.

This stage does not *find* techniques. It reviews what the deterministic pipeline
already found and votes to keep or drop each one. That direction matters: a
generative model asked to produce ATT&CK IDs from prose will confidently emit
plausible, unsupported IDs — the failure mode that makes automated mapping
untrustworthy in the first place. Used as a filter over candidates that already
carry citations, the model can only remove findings, so a hallucination costs
recall instead of injecting a fabricated mapping.

Design rules, enforced in code below:

1. **Local only.** Talks to Ollama on localhost. No cloud endpoints, no API keys.
   A tool that transmits incident-report text to a third party is unusable in the
   environments this is aimed at.
2. **Can only downgrade.** The model's verdict may lower confidence or drop a
   finding. It can never raise confidence and never add a technique.
3. **Quotes must be real.** Any span the model cites is checked against the source
   text. An unverifiable quote invalidates that verdict, and the deterministic
   result stands.
4. **Failure is non-fatal.** No Ollama, no model, bad JSON, timeout — the pass is
   skipped with a warning and the deterministic findings are returned unchanged.

Because it can only remove findings, this pass trades recall for precision. It is
off by default because the deterministic pipeline's precision is already the
stronger half of its performance.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

from .pipeline import MappingResult

DEFAULT_MODEL = "llama3.1:8b"
DEFAULT_HOST = "http://localhost:11434"
TIMEOUT_SECONDS = 120

# How much a "not supported" verdict scales confidence down. Not zero: the model
# is one opinion against a matched behavioral phrase, and it is wrong often enough
# that silently deleting the finding is worse than demoting it below threshold.
REJECT_SCALE = 0.4

PROMPT = """You are auditing automated MITRE ATT&CK mappings for a threat report.

For each candidate below you get the technique, and the exact sentence from the \
report that a matcher used to justify it.

Decide, for each, whether that sentence genuinely describes the adversary \
performing that technique.

Answer "no" when:
- the sentence describes a defensive recommendation, not adversary behavior
- the sentence says the activity did NOT happen, or was only hypothetical
- the sentence is about a different technique that merely shares vocabulary

Answer "yes" when the sentence describes the adversary actually doing it \
(including attempts that were blocked).

Reply with ONLY a JSON array, one object per candidate, in the same order:
[{{"id": "<technique id>", "supported": true|false, "quote": "<exact words from \
the sentence that decide it>"}}]

No prose, no markdown fences.

Candidates:
{candidates}
"""


@dataclass
class Verdict:
    technique_id: str
    supported: bool
    quote: str
    quote_verified: bool


def _post(host: str, model: str, prompt: str) -> str:
    payload = json.dumps(
        {
            "model": model,
            "prompt": prompt,
            "stream": False,
            # Deterministic decoding: this is an audit step, and a different answer
            # on a re-run of the same report would make the output unciteable.
            "options": {"temperature": 0.0, "num_predict": 1400},
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{host.rstrip('/')}/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
        body = json.load(response)
    return body.get("response", "")


def _extract_json_array(raw: str) -> list[dict]:
    """Pull the first JSON array out of a model response.

    Models wrap output in prose or fences despite instructions, so the array is
    located by bracket matching rather than trusting the response shape.
    """
    start = raw.find("[")
    if start < 0:
        return []
    depth = 0
    for i in range(start, len(raw)):
        if raw[i] == "[":
            depth += 1
        elif raw[i] == "]":
            depth -= 1
            if depth == 0:
                try:
                    parsed = json.loads(raw[start : i + 1])
                except json.JSONDecodeError:
                    return []
                return parsed if isinstance(parsed, list) else []
    return []


def verify_with_llm(
    result: MappingResult,
    *,
    model: str = DEFAULT_MODEL,
    host: str = DEFAULT_HOST,
    max_candidates: int = 40,
) -> list[Verdict]:
    """Audit `result` in place. Returns the verdicts applied.

    Only non-implied findings are audited; implied parents follow their child.
    """
    candidates = [f for f in result.findings if f.implied_by is None][:max_candidates]
    if not candidates:
        return []

    lines: list[str] = []
    haystack = result.text.casefold()
    for f in candidates:
        cites = f.citations(result.spans)
        sentence = cites[0][0].snippet(300) if cites else ""
        lines.append(
            f"- id: {f.technique_id}\n"
            f"  technique: {f.technique.name}\n"
            f"  sentence: {sentence}"
        )

    try:
        raw = _post(host, model, PROMPT.format(candidates="\n".join(lines)))
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        print(
            f"warning: local LLM unavailable at {host} ({exc}); "
            "keeping deterministic findings",
            file=sys.stderr,
        )
        return []

    parsed = _extract_json_array(raw)
    if not parsed:
        print(
            "warning: could not parse a JSON array from the model response; "
            "keeping deterministic findings",
            file=sys.stderr,
        )
        return []

    by_id = {f.technique_id: f for f in candidates}
    verdicts: list[Verdict] = []

    for item in parsed:
        if not isinstance(item, dict):
            continue
        tid = str(item.get("id", "")).strip()
        finding = by_id.get(tid)
        if finding is None:
            # A technique we never proposed. The model is not permitted to add
            # findings, so this is discarded rather than acted on.
            continue
        quote = str(item.get("quote", "") or "")
        verified = bool(quote) and " ".join(quote.split()).casefold() in haystack
        supported = bool(item.get("supported", True))

        verdicts.append(Verdict(tid, supported, quote, verified))

        if supported:
            continue
        if not verified:
            print(
                f"note: rejecting verdict for {tid} — quoted text is not in the "
                "source document",
                file=sys.stderr,
            )
            continue
        finding.confidence = round(finding.confidence * REJECT_SCALE, 4)
        finding.band = type(finding.band).of(finding.confidence)

    kept = {f.technique_id for f in result.findings if f.confidence >= result.threshold}
    result.findings = [
        f
        for f in result.findings
        if f.confidence >= result.threshold
        and (f.implied_by is None or f.implied_by in kept)
    ]
    result.findings.sort(key=lambda f: (-f.confidence, f.technique_id))
    return verdicts
