import math
from collections import Counter


def shannon_entropy(value: str) -> float:
    """Bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_random(label: str) -> bool:
    """Heuristic for machine-generated DNS labels (e.g. `k8f3qz7x2m`).

    Long labels with very high entropy, or moderately high entropy that mixes letters and digits.
    """
    if len(label) < 8:
        return False
    h = shannon_entropy(label)
    has_digit = any(ch.isdigit() for ch in label)
    has_alpha = any(ch.isalpha() for ch in label)
    vowels = sum(ch in "aeiou" for ch in label)
    if h >= 3.5:
        return True
    return h >= 3.0 and has_digit and has_alpha and vowels / len(label) < 0.25
