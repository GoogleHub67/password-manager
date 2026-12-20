"""Placeholder for future, user-confirmed content classification.

Do not log or persist input values. Classification is advisory; the user
must confirm any action involving clipboard content.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Classification:
    category: str
    confidence: float


def classify_text(_value: str) -> Classification:
    """Return an unimplemented result until a reviewed classifier exists."""
    return Classification(category="unclassified", confidence=0.0)
