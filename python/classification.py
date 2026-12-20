"""Optional, user-confirmed classification placeholder.

This module is not part of the security-critical vault implementation.
Do not log or persist input values.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Classification:
    category: str
    confidence: float


def classify_text(_value: str) -> Classification:
    return Classification(category="unclassified", confidence=0.0)
