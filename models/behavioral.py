"""Unsupervised behavioral biometrics model using IsolationForest."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import numpy as np
from sklearn.ensemble import IsolationForest


@dataclass
class BehavioralFeatures:
    keystrokes_per_sec: float
    mouse_speed_px_sec: float
    error_rate: float

    def as_array(self) -> np.ndarray:
        return np.array(
            [self.keystrokes_per_sec, self.mouse_speed_px_sec, self.error_rate],
            dtype=float,
        )


class BehavioralRiskModel:
    """Wrapper around IsolationForest configured for anomaly-based risk."""

    def __init__(self) -> None:
        self.model = IsolationForest(
            contamination=0.05,
            random_state=42,
            n_estimators=150,
        )
        self._is_fit = False

    def fit(self, samples: Iterable[BehavioralFeatures]) -> None:
        matrix = np.vstack([sample.as_array() for sample in samples])
        self.model.fit(matrix)
        self._is_fit = True

    def ensure_bootstrap(self) -> None:
        if self._is_fit:
            return
        baseline = [
            BehavioralFeatures(4.8, 1100, 0.01),
            BehavioralFeatures(5.1, 980, 0.02),
            BehavioralFeatures(4.6, 1200, 0.01),
            BehavioralFeatures(5.0, 1010, 0.015),
            BehavioralFeatures(4.9, 1060, 0.018),
            BehavioralFeatures(5.2, 950, 0.012),
            BehavioralFeatures(4.7, 1150, 0.022),
            BehavioralFeatures(5.0, 1000, 0.014),
        ]
        self.fit(baseline)

    def score_risk(self, feature: BehavioralFeatures) -> tuple[float, str]:
        """Map IsolationForest anomaly score into a 0-100 risk scale."""
        self.ensure_bootstrap()
        arr = feature.as_array().reshape(1, -1)
        decision = float(self.model.decision_function(arr)[0])
        # decision_function: higher means more normal. Map to risk.
        risk = np.clip((0.2 - decision) * 220, 0, 100)
        reasoning = f"Behavioral anomaly decision={decision:.4f}"
        return float(risk), reasoning
