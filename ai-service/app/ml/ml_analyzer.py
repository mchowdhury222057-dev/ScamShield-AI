"""Runtime wrapper around the trained spam/scam classifier.

Emits an `ml_spam_pattern` red flag into the noisy-OR scorer when P(spam) >= threshold (default 0.55).
The flag's weight scales with confidence (0.15 → 0.35) so the classifier alone can make a message
SUSPICIOUS but never HIGH_RISK_SCAM — rules and URL evidence stay the primary signal.
"""

import logging
import warnings
from functools import lru_cache
from typing import Any

import joblib
import sklearn

from app.analyzers.signals import Finding, finding
from app.config import get_settings
from app.ml.train import MODEL_PATH, train_bundle

logger = logging.getLogger(__name__)

MIN_WORDS = 4
MIN_WEIGHT = 0.15
MAX_WEIGHT = 0.35


@lru_cache(maxsize=1)
def get_model() -> dict[str, Any] | None:
    """Loads the saved model; retrains in memory if it is missing or was built with another scikit-learn."""
    if not get_settings().ml_enabled:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            bundle = joblib.load(MODEL_PATH)  # trusted local artifact produced by app.ml.train
        if bundle.get("sklearn_version") != sklearn.__version__:
            raise RuntimeError(f"model built with scikit-learn {bundle.get('sklearn_version')}, running {sklearn.__version__}")
        return bundle
    except Exception as exc:  # missing file, version drift, corrupt pickle
        logger.warning("Spam model not loadable (%s); training in memory from the built-in dataset", exc)
        try:
            return train_bundle(with_metrics=False)
        except Exception:
            logger.exception("In-memory spam model training failed; ML signal disabled")
            return None


def spam_probability(sanitized_text: str) -> float | None:
    bundle = get_model()
    if bundle is None:
        return None
    return float(bundle["pipeline"].predict_proba([sanitized_text])[0][1])


def weight_for(probability: float, threshold: float) -> float:
    span = max(1e-6, 1.0 - threshold)
    return round(MIN_WEIGHT + (MAX_WEIGHT - MIN_WEIGHT) * min(1.0, max(0.0, (probability - threshold) / span)), 3)


def ml_finding(sanitized_text: str) -> Finding | None:
    if len(sanitized_text.split()) < MIN_WORDS:
        return None
    probability = spam_probability(sanitized_text)
    threshold = get_settings().ml_threshold
    if probability is None or probability < threshold:
        return None
    return finding(
        "ml_spam_pattern",
        explanation=(
            f"A text classifier trained on known scam and legitimate messages rates this message "
            f"{probability:.0%} likely to be spam or fraud."
        ),
        weight=weight_for(probability, threshold),
    )


def model_info() -> dict[str, Any]:
    bundle = get_model()
    if bundle is None:
        return {"enabled": False}
    return {
        "enabled": True,
        "version": bundle.get("version"),
        "samples": bundle.get("n_samples"),
        "threshold": get_settings().ml_threshold,
        "cv_metrics": bundle.get("metrics") or None,
    }
