"""Load the derived ATT&CK index built by scripts/build_index.py."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
INDEX_PATH = DATA_DIR / "attack_index.json"


class IndexMissingError(RuntimeError):
    """The derived index is absent; the caller needs to build it."""


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    description: str
    tactics: tuple[str, ...]
    platforms: tuple[str, ...]
    data_sources: tuple[str, ...]
    detection: str
    is_subtechnique: bool
    parent: str | None
    children: tuple[str, ...]
    url: str | None

    @property
    def tactic_label(self) -> str:
        return ", ".join(self.tactics) if self.tactics else "(no tactic)"


@dataclass(frozen=True)
class Entity:
    """A named piece of software or a threat group, with its documented techniques."""

    id: str
    name: str
    kind: str  # "software" | "group"
    aliases: tuple[str, ...]
    techniques: tuple[str, ...]
    url: str | None


@dataclass
class AttackIndex:
    attack_version: str
    techniques: dict[str, Technique]
    entities: dict[str, Entity]
    tactics: tuple[str, ...]
    attribution: str = ""
    _alias_map: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        # Longest alias first so "Cobalt Strike" wins over a bare "Cobalt" entry.
        for eid, ent in self.entities.items():
            for alias in ent.aliases:
                self._alias_map.setdefault(alias.casefold(), eid)

    def get(self, tid: str) -> Technique | None:
        return self.techniques.get(tid)

    def resolve_alias(self, text: str) -> str | None:
        return self._alias_map.get(text.casefold())

    @property
    def aliases_by_length(self) -> list[tuple[str, str]]:
        """(alias, entity_id) pairs, longest alias first."""
        pairs = [(a, e) for a, e in self._alias_map.items()]
        pairs.sort(key=lambda p: (-len(p[0]), p[0]))
        return pairs

    def parent_of(self, tid: str) -> str | None:
        tech = self.techniques.get(tid)
        return tech.parent if tech else None

    def family(self, tid: str) -> set[str]:
        """A technique plus its parent and siblings — used to damp double-counting."""
        tech = self.techniques.get(tid)
        if tech is None:
            return {tid}
        root = tech.parent or tid
        out = {root, tid}
        parent = self.techniques.get(root)
        if parent:
            out.update(parent.children)
        return out


def load_index(path: Path | None = None) -> AttackIndex:
    """Read the derived index from disk. Not cached; see cached_index()."""
    path = path or INDEX_PATH
    if not path.exists():
        raise IndexMissingError(
            f"ATT&CK index not found at {path}.\n"
            "Build it with:  python scripts/build_index.py --download"
        )
    raw = json.loads(path.read_text(encoding="utf-8"))

    techniques = {
        tid: Technique(
            id=t["id"],
            name=t["name"],
            description=t.get("description", ""),
            tactics=tuple(t.get("tactics", ())),
            platforms=tuple(t.get("platforms", ())),
            data_sources=tuple(t.get("data_sources", ())),
            detection=t.get("detection", ""),
            is_subtechnique=bool(t.get("is_subtechnique")),
            parent=t.get("parent"),
            children=tuple(t.get("children", ())),
            url=t.get("url"),
        )
        for tid, t in raw["techniques"].items()
    }
    entities = {
        eid: Entity(
            id=e["id"],
            name=e["name"],
            kind=e["kind"],
            aliases=tuple(e.get("aliases", ())),
            techniques=tuple(e.get("techniques", ())),
            url=e.get("url"),
        )
        for eid, e in raw.get("entities", {}).items()
    }
    return AttackIndex(
        attack_version=raw.get("attack_version", "unknown"),
        techniques=techniques,
        entities=entities,
        tactics=tuple(raw.get("tactics", ())),
        attribution=raw.get("attribution", ""),
    )


@lru_cache(maxsize=4)
def cached_index(path: str | None = None) -> AttackIndex:
    return load_index(Path(path) if path else None)
