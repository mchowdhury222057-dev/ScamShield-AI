"""Train the spam/scam classifier and save it to app/ml/spam_model.joblib.

    python -m app.ml.train            # evaluate (5-fold CV) + train + save
    python -m app.ml.train --quiet    # same, minimal output (used in the Docker build)

Model: TF-IDF word (1,2)-grams + char_wb (3,5)-grams → sigmoid-calibrated, class-balanced LogisticRegression.
Training text goes through the production redactor first, so PII tokens match what the model sees at inference.
"""

import argparse
import sys
import warnings
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict
from sklearn.pipeline import FeatureUnion, Pipeline

from app.ml.dataset import load_dataset
from app.redaction import redact

MODEL_PATH = Path(__file__).with_name("spam_model.joblib")
MODEL_VERSION = "tfidf-lr-1.0.0"
DEFAULT_THRESHOLD = 0.55


def build_pipeline() -> Pipeline:
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    analyzer="word",
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    # keep redaction tokens like [phone_redacted] as single features
                    token_pattern=r"(?u)\[\w+\]|\b\w[\w'-]*\b",
                ),
            ),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)),
        ]
    )
    classifier = CalibratedClassifierCV(
        LogisticRegression(C=4.0, class_weight="balanced", max_iter=5000),
        method="sigmoid",
        cv=5,
        ensemble=False,
    )
    return Pipeline([("features", features), ("clf", classifier)])


def prepared_dataset() -> tuple[list[str], np.ndarray]:
    texts, labels = load_dataset()
    return [redact(t).sanitized_text for t in texts], np.asarray(labels)


def evaluate(texts: list[str], labels: np.ndarray, threshold: float = DEFAULT_THRESHOLD) -> dict[str, float]:
    """Out-of-fold metrics from stratified 5-fold cross-validation."""
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    proba = cross_val_predict(build_pipeline(), texts, labels, cv=cv, method="predict_proba")[:, 1]
    pred = (proba >= threshold).astype(int)
    return {
        "accuracy": round(float(accuracy_score(labels, pred)), 3),
        "precision": round(float(precision_score(labels, pred, zero_division=0)), 3),
        "recall": round(float(recall_score(labels, pred, zero_division=0)), 3),
        "f1": round(float(f1_score(labels, pred, zero_division=0)), 3),
        "roc_auc": round(float(roc_auc_score(labels, proba)), 3),
    }


def train_bundle(*, with_metrics: bool = True) -> dict[str, Any]:
    texts, labels = prepared_dataset()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", category=UserWarning)
        metrics = evaluate(texts, labels) if with_metrics else {}
        pipeline = build_pipeline().fit(texts, labels)
    return {
        "pipeline": pipeline,
        "version": MODEL_VERSION,
        "sklearn_version": sklearn.__version__,
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "n_samples": len(texts),
        "n_spam": int(labels.sum()),
        "threshold": DEFAULT_THRESHOLD,
        "metrics": metrics,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=MODEL_PATH)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)

    bundle = train_bundle()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, args.out, compress=3)

    size_kb = args.out.stat().st_size / 1024
    if args.quiet:
        print(f"spam model saved ({bundle['n_samples']} samples, cv f1={bundle['metrics']['f1']}) -> {args.out}")
    else:
        print(f"Model {bundle['version']} · scikit-learn {bundle['sklearn_version']}")
        print(f"Samples: {bundle['n_samples']} ({bundle['n_spam']} scam / {bundle['n_samples'] - bundle['n_spam']} legitimate)")
        print(f"5-fold CV @ threshold {bundle['threshold']}: " + ", ".join(f"{k}={v}" for k, v in bundle["metrics"].items()))
        print(f"Saved {args.out} ({size_kb:.0f} KB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
