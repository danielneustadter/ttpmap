"""Output formats: text, JSON, ATT&CK Navigator layer, and a standalone HTML report.

The HTML report is the primary artifact for a human reader. Its organizing
principle is that no finding appears without the sentence that produced it — the
citation is not an appendix, it is the finding. Suppressed matches get their own
section for the same reason: an analyst needs to see what the tool decided *not*
to map in order to trust what it did.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .pipeline import MappingResult
from .score import Band

BAND_LABEL = {
    Band.HIGH: "high",
    Band.MODERATE: "moderate",
    Band.LOW: "low",
}

# Navigator scores are 0-100 integers.
_NAV_LAYER_VERSION = "4.5"
_NAV_VERSION = "5.1.0"


def to_text(result: MappingResult, *, show_citations: bool = True) -> str:
    lines: list[str] = []
    lines.append(f"{result.source_name} — ATT&CK v{result.attack_version}")
    real = [f for f in result.findings if f.implied_by is None]
    implied = [f for f in result.findings if f.implied_by is not None]
    lines.append(
        f"{len(real)} technique(s) mapped, {len(implied)} implied parent(s), "
        f"{len(result.suppressed)} suppressed, threshold {result.threshold:.2f}"
    )
    lines.append("")
    for f in real:
        flag = "*" if f.corroborated else " "
        lines.append(
            f"{flag} {f.confidence:0.2f}  {BAND_LABEL[f.band]:<8} {f.technique_id:<12} "
            f"{f.technique.name}"
        )
        lines.append(f"           {f.technique.tactic_label}")
        if show_citations:
            for span, evidence in f.citations(result.spans)[:3]:
                lines.append(f'           "{span.snippet(150)}"')
                for e in evidence:
                    lines.append(f"             - {e.detail}")
        lines.append("")

    if implied:
        lines.append("Implied parent techniques (inferred from a sub-technique):")
        for f in implied:
            lines.append(
                f"  {f.confidence:0.2f}  {f.technique_id:<12} {f.technique.name} "
                f"(from {f.implied_by})"
            )
        lines.append("")

    if result.suppressed:
        lines.append("Deliberately not mapped:")
        for s in result.suppressed:
            lines.append(
                f"  [{s.scope.value}] {s.technique_id:<12} {s.technique_name} "
                f"— trigger: {s.trigger!r}"
            )
    return "\n".join(lines)


def to_json(result: MappingResult) -> str:
    payload = {
        "source": result.source_name,
        "attack_version": result.attack_version,
        "threshold": result.threshold,
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "findings": [
            {
                "technique_id": f.technique_id,
                "name": f.technique.name,
                "tactics": list(f.technique.tactics),
                "url": f.technique.url,
                "confidence": round(f.confidence, 4),
                "band": f.band.value,
                "corroborated": f.corroborated,
                "channels": sorted(f.channels),
                "implied_by": f.implied_by,
                "citations": [
                    {
                        "span_start": span.start,
                        "span_end": span.end,
                        "text": span.text,
                        "evidence": [
                            {
                                "kind": e.kind,
                                "signal": round(e.signal, 4),
                                "detail": e.detail,
                                "start": e.start,
                                "end": e.end,
                                "quote": e.quote,
                            }
                            for e in evidence
                        ],
                    }
                    for span, evidence in f.citations(result.spans)
                ],
            }
            for f in result.findings
        ],
        "suppressed": [
            {
                "technique_id": s.technique_id,
                "name": s.technique_name,
                "scope": s.scope.value,
                "trigger": s.trigger,
                "quote": s.quote,
            }
            for s in result.suppressed
        ],
        "entities": [
            {
                "entity_id": h.entity_id,
                "name": h.name,
                "kind": h.kind,
                "matched_text": h.matched_text,
                "start": h.start,
            }
            for h in result.entity_hits
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def to_navigator_layer(result: MappingResult, *, name: str | None = None) -> str:
    """An ATT&CK Navigator layer, scored by confidence.

    Implied parents are included but marked in the comment, so a reader importing
    the layer can tell an observed mapping from an inferred one instead of seeing
    a uniformly confident heatmap.
    """
    major = result.attack_version.split(".")[0]
    techniques = []
    for f in result.findings:
        comment_lines = [f"confidence {f.confidence:.2f} ({f.band.value})"]
        if f.implied_by:
            comment_lines.append(f"IMPLIED by {f.implied_by} — not directly observed")
        for span, evidence in f.citations(result.spans)[:2]:
            comment_lines.append(f'"{span.snippet(200)}"')
            comment_lines.extend(f"  - {e.detail}" for e in evidence)
        techniques.append(
            {
                "techniqueID": f.technique_id,
                "score": int(round(f.confidence * 100)),
                "comment": "\n".join(comment_lines),
                "enabled": True,
            }
        )

    layer = {
        "name": name or f"ttpmap — {result.source_name}",
        "versions": {
            "attack": major,
            "navigator": _NAV_VERSION,
            "layer": _NAV_LAYER_VERSION,
        },
        "domain": "enterprise-attack",
        "description": (
            f"Generated by ttpmap from {result.source_name}. "
            f"Scores are match confidence (0-100), not analytic probability. "
            f"Threshold {result.threshold:.2f}."
        ),
        "techniques": techniques,
        "gradient": {
            "colors": ["#fdebd0", "#f39c12", "#c0392b"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "high (>=0.75)", "color": "#c0392b"},
            {"label": "moderate (>=0.50)", "color": "#f39c12"},
            {"label": "low (>=0.35)", "color": "#fdebd0"},
        ],
        "showTacticRowBackground": True,
        "sorting": 3,
    }
    return json.dumps(layer, indent=2, ensure_ascii=False)


def _highlight(span_text: str, span_start: int, evidence) -> str:
    """Render a span with its cue regions wrapped in <mark>.

    Offsets are absolute into the source document, so they are rebased onto the
    span before slicing. Regions are applied right-to-left so earlier inserts do
    not shift later offsets.
    """
    regions = sorted(
        {
            (e.start - span_start, e.end - span_start)
            for e in evidence
            if e.kind == "cue" and e.start is not None and e.end is not None
        },
        reverse=True,
    )
    out = span_text
    for start, end in regions:
        if 0 <= start < end <= len(out):
            out = (
                out[:start]
                + "\x00MARK\x01"
                + out[start:end]
                + "\x00/MARK\x01"
                + out[end:]
            )
    escaped = html.escape(out)
    return escaped.replace("\x00MARK\x01", "<mark>").replace("\x00/MARK\x01", "</mark>")


def to_html(result: MappingResult) -> str:
    real = [f for f in result.findings if f.implied_by is None]
    implied = [f for f in result.findings if f.implied_by is not None]
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    rows: list[str] = []
    for f in real:
        cites: list[str] = []
        for span, evidence in f.citations(result.spans):
            details = "".join(
                f"<li><span class='k k-{html.escape(e.kind)}'>{html.escape(e.kind)}</span>"
                f"{html.escape(e.detail)}</li>"
                for e in evidence
            )
            cites.append(
                "<blockquote>"
                f"<p>{_highlight(span.text, span.start, evidence)}</p>"
                f"<ul class='ev'>{details}</ul>"
                f"<div class='off'>chars {span.start}–{span.end}</div>"
                "</blockquote>"
            )
        tactics = html.escape(f.technique.tactic_label)
        url = f.technique.url or "#"
        corr = (
            "<span class='badge corr' title='supported by more than one independent "
            "evidence channel'>corroborated</span>"
            if f.corroborated
            else ""
        )
        rows.append(
            f"""
      <article class="finding {f.band.value}">
        <header>
          <span class="conf">{f.confidence:0.2f}</span>
          <span class="band band-{f.band.value}">{BAND_LABEL[f.band]}</span>
          <a class="tid" href="{html.escape(url)}" rel="noreferrer noopener"
             target="_blank">{html.escape(f.technique_id)}</a>
          <span class="tname">{html.escape(f.technique.name)}</span>
          {corr}
        </header>
        <div class="tactics">{tactics}</div>
        {''.join(cites)}
      </article>"""
        )

    implied_html = ""
    if implied:
        items = "".join(
            f"<li><code>{html.escape(f.technique_id)}</code> "
            f"{html.escape(f.technique.name)} "
            f"<span class='muted'>inferred from {html.escape(f.implied_by or '')}</span></li>"
            for f in implied
        )
        implied_html = f"""
    <section>
      <h2>Implied parent techniques</h2>
      <p class="note">Inferred from a confident sub-technique rather than observed
      in the text. Excluded from precision and recall scoring.</p>
      <ul class="plain">{items}</ul>
    </section>"""

    suppressed_html = ""
    if result.suppressed:
        items = "".join(
            f"<li><span class='scope scope-{html.escape(s.scope.value)}'>"
            f"{html.escape(s.scope.value)}</span> "
            f"<code>{html.escape(s.technique_id)}</code> "
            f"{html.escape(s.technique_name)}<br>"
            f"<span class='muted'>trigger: {html.escape(s.trigger)!s} — "
            f"“{html.escape(s.quote)}”</span></li>"
            for s in result.suppressed
        )
        suppressed_html = f"""
    <section>
      <h2>Deliberately not mapped</h2>
      <p class="note">These phrases matched a technique but sit in a negated,
      hypothetical, or advisory clause. They are shown so the suppression is
      auditable rather than invisible.</p>
      <ul class="plain suppressed">{items}</ul>
    </section>"""

    tactics_html = "".join(
        f"<span class='pill'>{html.escape(t)}</span>" for t in result.tactics_covered
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ttpmap — {html.escape(result.source_name)}</title>
<style>
  :root {{
    --bg: #ffffff; --fg: #1a1c1e; --muted: #5f6570; --line: #e3e6ea;
    --card: #f7f8fa; --high: #c0392b; --moderate: #b9770e; --low: #7d8590;
    --mark: #ffe9a8;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{
      --bg: #16181c; --fg: #e6e8eb; --muted: #9aa3af; --line: #2b2f36;
      --card: #1d2025; --high: #ff6b5e; --moderate: #f0a93c; --low: #8b95a1;
      --mark: #5a4a1a;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 2rem 1.25rem 4rem; background: var(--bg); color: var(--fg);
    font: 15px/1.55 ui-sans-serif, -apple-system, "Segoe UI", Roboto, sans-serif;
  }}
  main {{ max-width: 60rem; margin: 0 auto; }}
  h1 {{ font-size: 1.4rem; margin: 0 0 .3rem; }}
  h2 {{ font-size: 1.05rem; margin: 2.2rem 0 .6rem; }}
  .sub {{ color: var(--muted); font-size: .87rem; margin: 0 0 1.4rem; }}
  .stats {{
    display: flex; flex-wrap: wrap; gap: .5rem 1.5rem; padding: .8rem 1rem;
    background: var(--card); border: 1px solid var(--line); border-radius: 8px;
    font-size: .87rem; margin-bottom: 1.2rem;
  }}
  .stats b {{ font-variant-numeric: tabular-nums; }}
  .pill {{
    display: inline-block; padding: .12rem .5rem; margin: .12rem .2rem .12rem 0;
    border: 1px solid var(--line); border-radius: 999px; font-size: .78rem;
    color: var(--muted);
  }}
  .finding {{
    border: 1px solid var(--line); border-left: 3px solid var(--low);
    border-radius: 8px; padding: .85rem 1rem; margin: .7rem 0; background: var(--card);
  }}
  .finding.high {{ border-left-color: var(--high); }}
  .finding.moderate {{ border-left-color: var(--moderate); }}
  .finding header {{ display: flex; flex-wrap: wrap; gap: .55rem; align-items: baseline; }}
  .conf {{
    font-weight: 700; font-variant-numeric: tabular-nums; font-size: 1.02rem;
    min-width: 2.6rem;
  }}
  .band {{ font-size: .72rem; text-transform: uppercase; letter-spacing: .04em; }}
  .band-high {{ color: var(--high); }}
  .band-moderate {{ color: var(--moderate); }}
  .band-low {{ color: var(--low); }}
  .tid {{ font-family: ui-monospace, Menlo, Consolas, monospace; color: inherit; }}
  .tname {{ font-weight: 600; }}
  .tactics {{ color: var(--muted); font-size: .8rem; margin: .15rem 0 .5rem; }}
  .badge {{
    font-size: .7rem; padding: .1rem .4rem; border-radius: 4px;
    border: 1px solid var(--line); color: var(--muted);
  }}
  blockquote {{
    margin: .5rem 0 0; padding: .5rem .75rem; border-left: 2px solid var(--line);
  }}
  blockquote p {{ margin: 0 0 .35rem; }}
  mark {{ background: var(--mark); color: inherit; padding: 0 .1rem; border-radius: 2px; }}
  ul.ev {{ margin: .2rem 0 0; padding-left: 1rem; font-size: .82rem; color: var(--muted); }}
  .k {{
    display: inline-block; min-width: 3.6rem; font-size: .7rem; text-transform: uppercase;
    letter-spacing: .04em; margin-right: .4rem;
  }}
  .k-cue {{ color: var(--high); }}
  .k-lexical {{ color: var(--low); }}
  .k-entity {{ color: var(--moderate); }}
  .off {{ font-size: .72rem; color: var(--muted); margin-top: .3rem; }}
  ul.plain {{ list-style: none; padding: 0; }}
  ul.plain li {{
    padding: .45rem .6rem; border: 1px solid var(--line); border-radius: 6px;
    margin-bottom: .35rem; background: var(--card); font-size: .87rem;
  }}
  .scope {{
    font-size: .7rem; text-transform: uppercase; letter-spacing: .04em;
    padding: .08rem .35rem; border-radius: 4px; border: 1px solid var(--line);
    margin-right: .4rem;
  }}
  .muted {{ color: var(--muted); }}
  .note {{ color: var(--muted); font-size: .84rem; margin: .2rem 0 .7rem; }}
  code {{ font-family: ui-monospace, Menlo, Consolas, monospace; font-size: .85em; }}
  footer {{
    margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--line);
    color: var(--muted); font-size: .8rem;
  }}
</style>
</head>
<body>
<main>
  <h1>ATT&amp;CK mapping — {html.escape(result.source_name)}</h1>
  <p class="sub">Generated {generated} · ATT&amp;CK v{html.escape(result.attack_version)}
     · threshold {result.threshold:.2f}</p>

  <div class="stats">
    <span><b>{len(real)}</b> techniques mapped</span>
    <span><b>{len(implied)}</b> implied parents</span>
    <span><b>{len(result.suppressed)}</b> suppressed</span>
    <span><b>{len(result.spans)}</b> sentences analyzed</span>
  </div>

  <div>{tactics_html}</div>

  <section>
    <h2>Findings</h2>
    <p class="note">Confidence is <em>match</em> confidence — how strongly the text
    supports this technique. It is not an ICD 203 probability judgment about what
    happened, and the two vocabularies are kept separate on purpose.</p>
    {''.join(rows) if rows else '<p class="note">No techniques cleared the threshold.</p>'}
  </section>
  {implied_html}
  {suppressed_html}

  <footer>
    Generated by ttpmap. ATT&amp;CK® is a registered trademark of The MITRE
    Corporation; technique data is redistributed under the
    <a href="https://attack.mitre.org/resources/terms-of-use/"
       rel="noreferrer noopener" target="_blank">ATT&amp;CK Terms of Use</a>.
    Findings are candidate mappings for analyst review, not conclusions.
  </footer>
</main>
</body>
</html>
"""
