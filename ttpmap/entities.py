"""Detect named software and threat groups, and use them as corroboration.

If a report says "Mimikatz", MITRE already documents which techniques Mimikatz
is used for. That is a citable signal — it comes from ATT&CK, not from us.

But it is corroborating evidence only, never sufficient on its own. Naming
"APT29" does not mean a report describes all 100+ techniques MITRE attributes to
that group, and a tool that expands a group mention into its full technique list
produces impressive-looking output that is mostly unsupported. See
score.combine() for how the corroboration-only rule is enforced.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .attack import AttackIndex

# Aliases that are ordinary English words or too short to disambiguate. Matching
# these does more harm than good: a report mentioning "the next page" would
# otherwise pull in every technique attributed to the tool named "Page".
#
# The cost is real — we lose name-based detection of these specific entities. For
# the Windows built-ins among them (net, reg, ftp, at, cmd, arp) the gazetteer
# already covers the behaviors that matter ("net user /add", "net view"), which
# is the more precise signal anyway.
AMBIGUOUS_ALIASES = frozenset(
    {
        "at", "arp", "cmd", "ftp", "net", "page", "play", "reg", "tor",
        "snake", "shark", "spark", "flame", "viper", "griffon", "lv", "rtm",
        "ps1", "abk", "bbk", "dok", "frp", "orz", "tvt", "wce", "yty", "zox",
        "ping", "route", "systeminfo", "tasklist", "whoami", "esentutl",
    }
)

MIN_ALIAS_LEN = 4


@dataclass(frozen=True)
class EntityHit:
    entity_id: str
    name: str
    kind: str
    matched_text: str
    start: int
    end: int
    technique_count: int

    @property
    def specificity(self) -> float:
        """How much a mention of this entity narrows the technique space.

        A tool documented for 3 techniques is a sharp pointer; a group documented
        for 90 is nearly none. Decays as 1/sqrt(n) so the falloff is gradual
        rather than a cliff, and caps below 1.0 because no name alone is proof.
        """
        n = max(self.technique_count, 1)
        return min(0.85, 2.2 / (n**0.5))


class EntityMatcher:
    """Alias -> entity matcher, longest-alias-first, with ambiguity filtering."""

    def __init__(self, index: AttackIndex) -> None:
        self.index = index
        usable: list[tuple[str, str]] = []
        for alias, eid in index.aliases_by_length:
            if alias in AMBIGUOUS_ALIASES:
                continue
            if len(alias) < MIN_ALIAS_LEN:
                continue
            usable.append((alias, eid))
        self._aliases = usable
        # One alternation for a single pass over the text. Aliases are sorted
        # longest-first, and Python's re picks the leftmost-then-earliest
        # alternative, so "Cobalt Strike" wins over a hypothetical "Cobalt".
        if usable:
            body = "|".join(
                r"\s+".join(re.escape(p) for p in alias.split())
                for alias, _ in usable
            )
            self._pattern: re.Pattern[str] | None = re.compile(
                rf"(?<![A-Za-z0-9])(?:{body})(?![A-Za-z0-9])", re.IGNORECASE
            )
        else:
            self._pattern = None
        self._lookup = {alias: eid for alias, eid in usable}

    @property
    def alias_count(self) -> int:
        return len(self._aliases)

    def find(self, text: str) -> list[EntityHit]:
        if self._pattern is None:
            return []
        hits: list[EntityHit] = []
        seen: set[tuple[str, int]] = set()
        for match in self._pattern.finditer(text):
            raw = match.group(0)
            key = " ".join(raw.split()).casefold()
            eid = self._lookup.get(key)
            if eid is None:
                continue
            ent = self.index.entities.get(eid)
            if ent is None:
                continue
            dedup = (eid, match.start())
            if dedup in seen:
                continue
            seen.add(dedup)
            hits.append(
                EntityHit(
                    entity_id=eid,
                    name=ent.name,
                    kind=ent.kind,
                    matched_text=raw,
                    start=match.start(),
                    end=match.end(),
                    technique_count=len(ent.techniques),
                )
            )
        return hits
