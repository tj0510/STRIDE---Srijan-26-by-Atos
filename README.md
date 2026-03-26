# Adaptive Trust: Multi-Modal Identity Risk Scoring Engine

Winning-innovation prototype for the Atos Srijan challenge with deterministic cyber controls, hybrid behavioral ML, hardware DNA scoring, explainable outputs, and sandbox shadow profiling.

## Innovation Layer Implemented

1. **Invariant Intelligence (Hardware DNA)**
   - NTP-based clock skew sampling + fallback.
   - TCP stack fingerprinting using window size, TTL, and TCP options signature.
   - Combined DNA risk:
     \[
     R_{dna}=0.6\cdot R_{stack}+0.4\cdot R_{clock}
     \]

2. **Impossible Travel 2.0**
   - Haversine distance and velocity:
     \[
     V=\frac{d}{t_2-t_1}
     \]
   - If \(V > 1000\,\text{km/h}\), event marked as **Critical Impossible Travel**.

3. **Hybrid Multi-Modal Fusion**
   - `IsolationForest(contamination=0.05)` + lightweight LSTM-style recurrent anomaly model.
   - Behavioral fusion:
     \[
     R_{behavior}=0.65\cdot R_{iso}+0.35\cdot R_{lstm}
     \]

4. **Explainable AI (XAI)**
   - Every score response includes `reasoning_string`:
     - Example: `Score 85: Reason - Hardware DNA mismatch + Impossible Travel detected`.

5. **Shadow Profiling / Sandbox Routing**
   - If `risk_score > 80` and user is unknown, API returns `sandbox_redirect=true` with `/api/sandbox` route.

## Repository Structure

```text
api/
  main.py            # FastAPI routes (/score, /api/sandbox, /dashboard/summary)
  index.py           # Vercel entrypoint
  schemas.py         # Request/response models (includes reasoning_string + sandbox fields)
core/
  engine.py          # Weighted risk engine + deterministic override + hybrid fusion
  policy.py          # ALLOW / STEP_UP / DENY policy
  signals.py         # normalization helpers
models/
  behavioral.py      # IsolationForest model
  sequence.py        # LSTM-style temporal model
utils/
  geo.py             # Haversine + geovelocity
  threats.py         # honey objects + threat intel
  dna.py             # NTP skew + TCP fingerprinting
  device.py          # baseline skew helper class
simulators/
  generate_logs.py   # Faker + Scapy synthetic data
config/
  settings.py        # weights, thresholds, known users, intel
requirements.txt
vercel.json
README.md
```

## Risk Formula

Signal category weights:
- Geolocation/IP Context: **30%**
- Behavioral (Hybrid ML): **25%**
- Device DNA: **20%**
- Temporal Patterns: **15%**
- Threat Intel: **10%**

Base aggregation:
\[
\mathrm{Score}_{Base}=\max(S_i)+0.2\cdot\sum_{j\neq i}S_j
\]

Deterministic rule:
- Honey object interaction forces risk floor to **95+**.

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run Locally

```bash
uvicorn api.main:app --reload --port 8000
```

## API Endpoints

- `GET /health`
- `POST /score`
- `GET /api/sandbox`
- `GET /dashboard/summary`

### Sample Score Request

```bash
curl -X POST http://127.0.0.1:8000/score \
  -H "Content-Type: application/json" \
  -d '{
    "user_id":"unknown-9",
    "user_known":false,
    "source_ip":"185.220.101.1",
    "latitude":28.6139,
    "longitude":77.2090,
    "timestamp":"2026-03-26T10:00:00Z",
    "keystrokes_per_sec":1.2,
    "mouse_speed_px_sec":5800,
    "error_rate":0.41,
    "accessed_resources":["PROD_DB_KEYS.json"],
    "device_fingerprint":"fp-7788",
    "clock_skew_ms":130,
    "local_hour":3,
    "tcp_window_size":8192,
    "tcp_options":[["MSS",1460],["SAckOK",1]],
    "tcp_ttl":37
  }'
```

Expected: High risk, deterministic override, XAI reasoning string, and sandbox redirect for unknown high-risk entity.


## Security Hardening

- Input bounds added for coordinates, rates, clock skew, TCP metadata, and payload list sizes.
- Optional JWT authentication enabled for `/score` and `/api/sandbox` when `ADAPTIVE_TRUST_API_JWT_SECRET` is set.
- If JWT secret is not set, API runs in demo mode without auth for hackathon testing.

## Vercel Deployment

`vercel.json` is included and routes all requests to `api/index.py`.

## Performance Goal

The scoring path is in-memory + vectorized and returns measured `latency_ms` per request targeting **<200 ms**.
