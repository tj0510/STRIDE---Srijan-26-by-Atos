"""Lightweight LSTM-style temporal model for fast sequence anomaly scoring."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import numpy as np


@dataclass
class TemporalBehaviorPoint:
    keystrokes_per_sec: float
    mouse_speed_px_sec: float
    error_rate: float
    hour_of_day: float

    def as_array(self) -> np.ndarray:
        return np.array(
            [self.keystrokes_per_sec, self.mouse_speed_px_sec / 1000.0, self.error_rate, self.hour_of_day / 24.0],
            dtype=float,
        )


class LSTMStyleRiskModel:
    """Small recurrent model mimicking an LSTM gate flow for sub-ms inference."""

    def __init__(self, hidden_size: int = 4) -> None:
        self.hidden_size = hidden_size
        self._w = np.array(
            [
                [0.31, -0.21, 0.75, 0.12],
                [-0.17, 0.44, 0.18, -0.33],
                [0.52, 0.11, -0.24, 0.29],
                [-0.09, 0.38, 0.26, 0.41],
            ],
            dtype=float,
        )
        self._u = np.eye(hidden_size, dtype=float) * 0.25
        self._bias = np.array([0.03, -0.02, 0.01, 0.04], dtype=float)

    def _sigmoid(self, x: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-x))

    def score_risk(self, history: Iterable[TemporalBehaviorPoint]) -> tuple[float, str]:
        points = list(history)
        if not points:
            return 10.0, "No temporal history; default low temporal-ML risk"

        h = np.zeros((self.hidden_size,), dtype=float)
        c = np.zeros((self.hidden_size,), dtype=float)

        for point in points[-8:]:
            x = point.as_array()
            gates = self._w @ x + self._u @ h + self._bias
            i = self._sigmoid(gates)
            f = self._sigmoid(gates * 0.9)
            o = self._sigmoid(gates * 1.1)
            g = np.tanh(gates)
            c = f * c + i * g
            h = o * np.tanh(c)

        anomaly = float(np.linalg.norm(h - np.array([0.1, 0.1, 0.1, 0.1])))
        risk = float(np.clip(anomaly * 100.0, 0, 100))
        return risk, f"LSTM-style temporal anomaly={anomaly:.4f}"
