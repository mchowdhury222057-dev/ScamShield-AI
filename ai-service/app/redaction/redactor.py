from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.redaction.patterns import REPLACEMENTS, Candidate, find_candidates

ALL_TYPES: frozenset[str] = frozenset(REPLACEMENTS)


@dataclass
class Span:
    type: str
    start: int
    end: int
    replacement: str


@dataclass
class RedactionResult:
    sanitized_text: str
    counts_by_type: dict[str, int] = field(default_factory=dict)
    spans: list[Span] = field(default_factory=list)


def _resolve(candidates: list[Candidate]) -> list[Candidate]:
    """Pass 2: keep the highest-priority (then longest) candidate for any overlapping region."""
    ordered = sorted(candidates, key=lambda c: (-c.priority, -(c.end - c.start), c.start))
    accepted: list[Candidate] = []
    for c in ordered:
        if all(c.end <= a.start or c.start >= a.end for a in accepted):
            accepted.append(c)
    return accepted


def redact(text: str, enabled_types: Iterable[str] | None = None) -> RedactionResult:
    """Masks PII. Overlaps are resolved across *all* types first, so disabling a type leaves that
    value visible rather than letting a weaker pattern relabel it. Replacements are applied
    right-to-left so earlier offsets stay valid; returned spans use original-text offsets."""
    enabled = ALL_TYPES if enabled_types is None else frozenset(enabled_types) & ALL_TYPES
    selected = [c for c in _resolve(find_candidates(text)) if c.type in enabled]

    sanitized = text
    for c in sorted(selected, key=lambda c: c.start, reverse=True):
        sanitized = sanitized[: c.start] + REPLACEMENTS[c.type] + sanitized[c.end :]

    spans = [Span(c.type, c.start, c.end, REPLACEMENTS[c.type]) for c in sorted(selected, key=lambda c: c.start)]
    counts = dict(Counter(s.type for s in spans))
    return RedactionResult(sanitized_text=sanitized, counts_by_type=counts, spans=spans)
