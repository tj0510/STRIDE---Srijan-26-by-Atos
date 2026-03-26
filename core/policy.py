"""Adaptive friction policy controller."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class PolicyDecision:
    action: str
    reason: str


def decide_action(risk_score: float) -> PolicyDecision:
    if risk_score <= 30:
        return PolicyDecision(action="ALLOW", reason="Low risk: silent monitoring")
    if risk_score <= 70:
        return PolicyDecision(
            action="STEP_UP",
            reason="Medium risk: trigger OTP/biometric step-up",
        )
    return PolicyDecision(action="DENY", reason="High risk: deny and send SIEM alert")
