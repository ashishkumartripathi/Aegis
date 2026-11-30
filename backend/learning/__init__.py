"""Improve engine: continuous learning from verified human feedback only.

No self-training, no model-in-the-loop labels: every row in the dataset is a
decision a developer made about a specific finding, keyed by a location-free
fingerprint so the lesson transfers to the next occurrence of the same rule.
"""

from backend.learning.calibrator import CONFIDENCE_LADDER, ConfidenceCalibrator, MIN_AGREEMENT_SHARE
from backend.learning.store import (
    FeedbackStore,
    build_fingerprint,
    default_features,
    fingerprint_for,
    normalize_signature,
)

__all__ = [
    "CONFIDENCE_LADDER",
    "ConfidenceCalibrator",
    "FeedbackStore",
    "MIN_AGREEMENT_SHARE",
    "build_fingerprint",
    "default_features",
    "fingerprint_for",
    "normalize_signature",
]
