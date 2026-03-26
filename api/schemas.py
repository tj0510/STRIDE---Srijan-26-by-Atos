"""Pydantic schemas for API I/O."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Tuple, Union

from pydantic import BaseModel, Field


class ScoreRequest(BaseModel):
    user_id: str
    source_ip: str
    latitude: float
    longitude: float
    timestamp: datetime
    keystrokes_per_sec: float = Field(..., ge=0)
    mouse_speed_px_sec: float = Field(..., ge=0)
    error_rate: float = Field(..., ge=0, le=1)
    accessed_resources: List[str] = Field(default_factory=list)
    device_fingerprint: str
    clock_skew_ms: float = 0
    local_hour: int = Field(..., ge=0, le=23)
    user_known: bool = True
    tcp_window_size: int = 65535
    tcp_options: Optional[List[Tuple[str, Union[str, int]]]] = None
    tcp_ttl: int = 64


class ScoreResponse(BaseModel):
    risk_score: float
    base_score: float
    action: str
    reasoning: List[str]
    reasoning_string: str
    deterministic_honey_override: bool
    sandbox_redirect: bool
    sandbox_route: Optional[str]
    weighted_signals: dict
    signal_risks: dict
    latency_ms: float
