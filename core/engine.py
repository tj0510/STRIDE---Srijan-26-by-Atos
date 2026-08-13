"""Core multi-modal identity risk scoring engine."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List

from config.settings import CONFIG
from core.signals import clamp_0_100, min_max_normalize
from models.behavioral import BehavioralFeatures, BehavioralRiskModel
from models.sequence import LSTMStyleRiskModel, TemporalBehaviorPoint
from utils.dna import hardware_dna_risk, ntp_clock_skew_ms, tcp_stack_fingerprint
from utils.geo import geovelocity_kmph, haversine_km
from utils.threats import detect_honey_object_access, threat_intel_risk


@dataclass
class LoginContext:
    user_id: str
    source_ip: str
    latitude: float
    longitude: float
    timestamp: datetime
    keystrokes_per_sec: float
    mouse_speed_px_sec: float
    error_rate: float
    accessed_resources: List[str]
    device_fingerprint: str
    clock_skew_ms: float
    local_hour: int
    user_known: bool = True
    tcp_window_size: int = 65535
    tcp_options: List[tuple[str, str | int]] | None = None
    tcp_ttl: int = 64


class RiskEngine:
    """Risk engine implementing weighted aggregation + deterministic overrides."""

    def __init__(self) -> None:
        self.behavior_model = BehavioralRiskModel()
        self.sequence_model = LSTMStyleRiskModel()
        self.last_seen: Dict[str, LoginContext] = {}
        self.device_hash_baseline: Dict[str, str] = {}
        self.temporal_history: dict[str, list[TemporalBehaviorPoint]] = defaultdict(list)

    def _geo_temporal_risk(self, current: LoginContext) -> tuple[float, float, str]:
        prev = self.last_seen.get(current.user_id)
        if not prev:
            return 15.0, 10.0, "First login event for user"

        distance_km = haversine_km(
            prev.latitude,
            prev.longitude,
            current.latitude,
            current.longitude,
        )
        velocity = geovelocity_kmph(distance_km, prev.timestamp, current.timestamp)

        geo_risk = min_max_normalize(distance_km, 0, 5000)
        temporal_risk = min_max_normalize(abs(current.local_hour - prev.local_hour), 0, 12)

        if velocity > CONFIG.thresholds.impossible_travel_kmph:
            geo_risk = max(geo_risk, 95.0)
            temporal_risk = max(temporal_risk, 85.0)
            reason = f"Critical Impossible Travel detected: {velocity:.1f}km/h"
            return geo_risk, temporal_risk, reason

        reason = f"Geo-temporal normal: distance={distance_km:.1f}km velocity={velocity:.1f}km/h"
        return geo_risk, temporal_risk, reason

    def _behavior_risk(self, context: LoginContext) -> tuple[float, str]:
        iso_risk, iso_reason = self.behavior_model.score_risk(
            BehavioralFeatures(
                keystrokes_per_sec=context.keystrokes_per_sec,
                mouse_speed_px_sec=context.mouse_speed_px_sec,
                error_rate=context.error_rate,
            )
        )

        user_history = self.temporal_history[context.user_id]
        lstm_risk, lstm_reason = self.sequence_model.score_risk(user_history)
        fused = clamp_0_100(0.65 * iso_risk + 0.35 * lstm_risk)
        return fused, f"Hybrid behavioral: {iso_reason}; {lstm_reason}"

    def _device_risk(self, context: LoginContext) -> tuple[float, str]:
        ntp_skew_ms, ntp_reason = ntp_clock_skew_ms(CONFIG.ntp_server)
        measured_skew = context.clock_skew_ms if context.clock_skew_ms != 0 else ntp_skew_ms

        fp_data = tcp_stack_fingerprint(
            tcp_window_size=context.tcp_window_size,
            tcp_options=context.tcp_options,
            ttl=context.tcp_ttl,
        )
        key = f"{context.user_id}:{context.device_fingerprint}"
        baseline = self.device_hash_baseline.get(key)
        risk, dna_reason = hardware_dna_risk(
            baseline_hash=baseline,
            candidate_hash=fp_data["fingerprint_hash"],
            clock_skew_ms=measured_skew,
        )
        if baseline is None:
            self.device_hash_baseline[key] = fp_data["fingerprint_hash"]

        return risk, f"{dna_reason}; {ntp_reason}"

    def _score_base(self, weighted_signals: Dict[str, float]) -> float:
        r"""Max + weighted sum blending.

        \[
        \mathrm{Score}_{Base} = \max(S_i) + 0.2 \cdot \sum_{j \neq i}S_j
        \]
        """
        items = list(weighted_signals.values())
        if not items:
            return 0.0
        primary = max(items)
        remainder = sum(items) - primary
        return clamp_0_100(primary + 0.2 * remainder)

    def _xai_reasoning(self, risk_score: float, reasons: list[str]) -> str:
        top = "; ".join(reasons[:3])
        return f"Score {risk_score:.2f}: Reason - {top}"

    def score(self, context: LoginContext) -> dict:
        geolocation_risk, temporal_risk, geo_reason = self._geo_temporal_risk(context)
        behavioral_risk, behavior_reason = self._behavior_risk(context)
        device_risk, device_reason = self._device_risk(context)
        threat_risk, threat_reason = threat_intel_risk(context.source_ip, CONFIG.threat_blacklist_ips)

        honey_triggered, honey_reason = detect_honey_object_access(context.accessed_resources, CONFIG.honey_objects)

        weighted = {
            "geolocation_ip": geolocation_risk * CONFIG.weights.geolocation_ip,
            "behavioral_ml": behavioral_risk * CONFIG.weights.behavioral_ml,
            "device_dna": device_risk * CONFIG.weights.device_dna,
            "temporal_patterns": temporal_risk * CONFIG.weights.temporal_patterns,
            "threat_intel": threat_risk * CONFIG.weights.threat_intel,
        }

        base_score = self._score_base(weighted)
        reasons = [geo_reason, behavior_reason, device_reason, threat_reason]
        final_score = base_score

        if honey_triggered:
            final_score = max(final_score, CONFIG.thresholds.high_risk_floor_honey_object)
            reasons.append(honey_reason)
            reasons.append("Deterministic override applied: honey object trigger")

        self.last_seen[context.user_id] = context
        self.temporal_history[context.user_id].append(
            TemporalBehaviorPoint(
                keystrokes_per_sec=context.keystrokes_per_sec,
                mouse_speed_px_sec=context.mouse_speed_px_sec,
                error_rate=context.error_rate,
                hour_of_day=float(context.local_hour),
            )
        )

        known_user = context.user_known and context.user_id in CONFIG.known_users
        sandbox_redirect = (not known_user) and final_score > CONFIG.thresholds.sandbox_unknown_risk
        reasoning_string = self._xai_reasoning(final_score, reasons)

        return {
            "base_score": round(base_score, 2),
            "risk_score": round(clamp_0_100(final_score), 2),
            "weighted_signals": {k: round(v, 2) for k, v in weighted.items()},
            "signal_risks": {
                "geolocation_ip": round(geolocation_risk, 2),
                "behavioral_ml": round(behavioral_risk, 2),
                "device_dna": round(device_risk, 2),
                "temporal_patterns": round(temporal_risk, 2),
                "threat_intel": round(threat_risk, 2),
            },
            "deterministic_honey_override": honey_triggered,
            "sandbox_redirect": sandbox_redirect,
            "sandbox_route": "/api/sandbox" if sandbox_redirect else None,
            "reasons": reasons,
            "reasoning_string": reasoning_string,
        }
