"""Hardware invariant logic (clock skew and fingerprint consistency)."""
from __future__ import annotations

from typing import Dict, Tuple


class DeviceInvariantTracker:
    """Tracks baseline hardware invariants per user/device key."""

    def __init__(self) -> None:
        self._baseline_skew_ms: Dict[str, float] = {}

    def compute_clock_skew_risk(
        self, user_key: str, measured_clock_skew_ms: float
    ) -> Tuple[float, str]:
        """Return 0-100 risk from deviation from baseline clock skew."""
        if user_key not in self._baseline_skew_ms:
            self._baseline_skew_ms[user_key] = measured_clock_skew_ms
            return 10.0, "New device baseline learned"

        baseline = self._baseline_skew_ms[user_key]
        deviation = abs(measured_clock_skew_ms - baseline)

        if deviation <= 10:
            risk = 5.0
        elif deviation <= 30:
            risk = 25.0
        elif deviation <= 60:
            risk = 55.0
        else:
            risk = 85.0

        return risk, f"Clock skew deviation={deviation:.1f}ms"
