"""ttpmap — map threat-report prose to MITRE ATT&CK techniques, with citations.

Every mapping carries the exact span of source text that produced it and the
evidence that justified it. The tool abstains rather than guessing.
"""

from .attack import AttackIndex, Entity, IndexMissingError, Technique, load_index
from .pipeline import Finding, MappingResult, map_report
from .score import Band, Evidence

__version__ = "0.1.0"

__all__ = [
    "AttackIndex",
    "Band",
    "Entity",
    "Evidence",
    "Finding",
    "IndexMissingError",
    "MappingResult",
    "Technique",
    "load_index",
    "map_report",
]
