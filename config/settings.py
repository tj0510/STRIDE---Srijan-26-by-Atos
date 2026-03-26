"""Configuration and tunable thresholds for Adaptive Trust."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Set


@dataclass(frozen=True)
class RiskWeights:
    """Signal weights used after normalization to 0-100 scale."""

    geolocation_ip: float = 0.30
    behavioral_ml: float = 0.25
    device_dna: float = 0.20
    temporal_patterns: float = 0.15
    threat_intel: float = 0.10


@dataclass(frozen=True)
class Thresholds:
    """Policy and detector thresholds."""

    impossible_travel_kmph: float = 1000.0
    high_risk_floor_honey_object: float = 95.0
    sandbox_unknown_risk: float = 80.0
    low_max: float = 30.0
    medium_max: float = 70.0
    blacklist_risk: float = 90.0


@dataclass(frozen=True)
class AppConfig:
    """Global app configuration."""

    weights: RiskWeights = field(default_factory=RiskWeights)
    thresholds: Thresholds = field(default_factory=Thresholds)
    honey_objects: Set[str] = field(
        default_factory=lambda: {
            "PROD_DB_KEYS.json",
            "CEO_PRIVATE_DRAFT.pdf",
            "payroll_master_seed.txt",
            "prod_root_rotate.sh",
        }
    )
    threat_blacklist_ips: Set[str] = field(
        default_factory=lambda: {
            "185.220.101.1",
            "45.95.147.12",
            "103.152.220.5",
        }
    )
    known_users: Set[str] = field(default_factory=lambda: {"user-0", "user-1", "user-2"})
    ntp_server: str = "pool.ntp.org"
    baseline_clock_skew_ms: Dict[str, float] = field(default_factory=dict)


CONFIG = AppConfig()
