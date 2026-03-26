"""FastAPI application for real-time adaptive trust scoring."""
from __future__ import annotations

import time

from fastapi import FastAPI

from api.schemas import ScoreRequest, ScoreResponse
from core.engine import LoginContext, RiskEngine
from core.policy import decide_action

app = FastAPI(title="Adaptive Trust Risk Scoring Engine", version="1.0.0")
engine = RiskEngine()


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.post("/score", response_model=ScoreResponse)
async def score_event(payload: ScoreRequest) -> ScoreResponse:
    t0 = time.perf_counter()

    result = engine.score(
        LoginContext(
            user_id=payload.user_id,
            source_ip=payload.source_ip,
            latitude=payload.latitude,
            longitude=payload.longitude,
            timestamp=payload.timestamp,
            keystrokes_per_sec=payload.keystrokes_per_sec,
            mouse_speed_px_sec=payload.mouse_speed_px_sec,
            error_rate=payload.error_rate,
            accessed_resources=payload.accessed_resources,
            device_fingerprint=payload.device_fingerprint,
            clock_skew_ms=payload.clock_skew_ms,
            local_hour=payload.local_hour,
        )
    )

    decision = decide_action(result["risk_score"])
    elapsed_ms = (time.perf_counter() - t0) * 1000

    result["reasons"].append(
        f"End-to-end scoring latency {elapsed_ms:.2f}ms (target < 200ms)"
    )

    return ScoreResponse(
        risk_score=result["risk_score"],
        base_score=result["base_score"],
        action=decision.action,
        reasoning=result["reasons"],
        deterministic_honey_override=result["deterministic_honey_override"],
        weighted_signals=result["weighted_signals"],
        signal_risks=result["signal_risks"],
        latency_ms=round(elapsed_ms, 2),
    )


@app.get("/dashboard/summary")
async def dashboard_summary() -> dict:
    total_tracked_users = len(engine.last_seen)
    return {
        "tracked_users": total_tracked_users,
        "model": "IsolationForest(contamination=0.05)",
        "policy_bands": {
            "allow": "0-30",
            "step_up": "31-70",
            "deny": "71-100",
        },
    }
