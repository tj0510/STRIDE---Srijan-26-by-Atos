"""Normalization helpers for heterogeneous security signals."""
from __future__ import annotations


def clamp_0_100(value: float) -> float:
    return max(0.0, min(100.0, value))


def min_max_normalize(value: float, low: float, high: float) -> float:
    """Scale raw signal to [0,100] using min-max normalization."""
    if high <= low:
        return 0.0
    scaled = (value - low) / (high - low)
    return clamp_0_100(100.0 * scaled)


def inverse_min_max_normalize(value: float, low: float, high: float) -> float:
    """Scale signal where lower is riskier (inverse relation) to [0,100]."""
    return 100.0 - min_max_normalize(value, low, high)
