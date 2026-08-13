"""Pydantic schemas for API I/O."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Tuple, Union

from pydantic import BaseModel, Field, conlist, constr, validator


class ScoreRequest(BaseModel):
    user_id: constr(strip_whitespace=True, min_length=1, max_length=64)  # type: ignore[valid-type]
    source_ip: constr(strip_whitespace=True, min_length=7, max_length=64)  # type: ignore[valid-type]
    latitude: float = Field(..., ge=-90, le=90)
    longitude: float = Field(..., ge=-180, le=180)
    timestamp: datetime
    keystrokes_per_sec: float = Field(..., ge=0, le=20)
    mouse_speed_px_sec: float = Field(..., ge=0, le=50000)
    error_rate: float = Field(..., ge=0, le=1)
    accessed_resources: conlist(str, min_items=0, max_items=20) = Field(default_factory=list)  # type: ignore[valid-type]
    device_fingerprint: constr(strip_whitespace=True, min_length=1, max_length=128)  # type: ignore[valid-type]
    clock_skew_ms: float = Field(default=0, ge=-10000, le=10000)
    local_hour: int = Field(..., ge=0, le=23)
    user_known: bool = True
    tcp_window_size: int = Field(default=65535, ge=0, le=2_000_000)
    tcp_options: Optional[List[Tuple[str, Union[str, int]]]] = None
    tcp_ttl: int = Field(default=64, ge=1, le=255)

    @validator("accessed_resources", each_item=True)
    def validate_resource_names(cls, value: str) -> str:
        if len(value) > 256:
            raise ValueError("resource name exceeds 256 chars")
        return value

    @validator("tcp_options")
    def cap_tcp_options(cls, value: Optional[List[Tuple[str, Union[str, int]]]]) -> Optional[List[Tuple[str, Union[str, int]]]]:
        if value is not None and len(value) > 16:
            raise ValueError("tcp_options supports max 16 options")
        return value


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
