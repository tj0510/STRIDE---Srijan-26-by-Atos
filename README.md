# Adaptive Trust: Multi-Modal Identity Risk Scoring Engine

Production-style prototype for the Atos Srijan Hackathon implementing real-time identity risk scoring with deterministic cyber defense overrides.

## 1) Reasoning & Logic Framework

### Normalization (0-100 Unified Risk Scale)
All heterogeneous inputs (latency, typing speed, geo distance, clock skew) are normalized into a common risk scale.

- Min-max normalization:
  \[
  R = 100 \cdot \frac{x - x_{min}}{x_{max} - x_{min}}
  \]
- Inverse min-max (where smaller means riskier):
  \[
  R = 100 - 100 \cdot \frac{x - x_{min}}{x_{max} - x_{min}}
  \]

This allows weighted aggregation with consistent semantics across all detectors.

### Deterministic Overrides
Honey-object access is treated as deterministic adversarial evidence.

- If user touches a decoy asset (e.g. `PROD_DB_KEYS.json`), the final score is forced to at least **95**.
- This override supersedes probabilistic ML outputs.

### Spatiotemporal Calculation (Impossible Travel)
The engine computes great-circle distance with Haversine and velocity between two login events:

\[
V = \frac{d}{t_2 - t_1}
\]

If \(V > 1000\) km/h, login is flagged as **Critical Impossible Travel**, and geolocation/temporal risk are strongly elevated.

### Asynchronous Processing (<200ms target)
FastAPI endpoint `/score` is asynchronous and calculates end-to-end request latency in milliseconds.

- In-memory state for previous login context keeps lookup O(1).
- IsolationForest inference is fast (single vector prediction).
- Response includes latency string and measured `latency_ms` for UX/SLA observability.

## 2) Repository Structure

```text
.
├── api/
│   ├── main.py                # FastAPI app and endpoints
│   └── schemas.py             # Pydantic request/response models
├── core/
│   ├── engine.py              # Risk engine and weighted formula
│   ├── policy.py              # Adaptive friction policy
│   └── signals.py             # Normalization utilities
├── models/
│   └── behavioral.py          # IsolationForest behavioral model
├── simulators/
│   └── generate_logs.py       # Faker + Scapy benign/attack logs
├── utils/
│   ├── device.py              # Hardware invariants (clock skew)
│   ├── geo.py                 # Haversine + geovelocity
│   └── threats.py             # Honey object + blacklist logic
├── config/
│   └── settings.py            # Thresholds, weights, static intel
├── data/                      # Generated outputs (jsonl / pcap)
├── requirements.txt
└── README.md
```

## 3) Risk Formula (Implemented)

Signal category weights:
- Geolocation/IP Context: 30%
- Behavioral (ML): 25%
- Device DNA: 20%
- Temporal Patterns: 15%
- Threat Intel: 10%

Weighted blending uses Max + Weighted Sum:

\[
\mathrm{Score}_{Base} = \max(S_i) + 0.2 \cdot \sum_{j \neq i} S_j
\]

Where each \(S_i\) is weighted contribution from a normalized signal.

## 4) Step-up Policy

- **0-30**: `ALLOW` (silent monitoring)
- **31-70**: `STEP_UP` (mock OTP / biometric re-verify)
- **71-100**: `DENY` (terminate + SIEM alert)

## 5) Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 6) Run the API

```bash
uvicorn api.main:app --reload --port 8000
```

Health check:

```bash
curl http://127.0.0.1:8000/health
```

## 7) Real-time Scoring Example

```bash
curl -X POST http://127.0.0.1:8000/score \
  -H "Content-Type: application/json" \
  -d '{
    "user_id":"user-1",
    "source_ip":"185.220.101.1",
    "latitude":28.6139,
    "longitude":77.2090,
    "timestamp":"2026-03-26T10:00:00Z",
    "keystrokes_per_sec":1.3,
    "mouse_speed_px_sec":5200,
    "error_rate":0.35,
    "accessed_resources":["PROD_DB_KEYS.json"],
    "device_fingerprint":"fp-7788",
    "clock_skew_ms":120,
    "local_hour":3
  }'
```

Expected behavior:
- High risk score with deterministic honey-object override (`>=95`)
- Action should be `DENY`
- Reasoning contains explainable detector messages.

## 8) Simulate Logs & Packets

```bash
python -m simulators.generate_logs --benign 50 --attack 20
```

Outputs:
- `data/simulated_logs.jsonl` (Faker-generated events)
- `data/session_hijack_simulation.pcap` (Scapy TCP SYN traffic)

## 9) Hallucination Safeguards

This prototype pins modern non-deprecated stack requirements:
- `scikit-learn>=1.2`
- `fastapi>=0.95`
- `scapy>=2.5`

All formula comments/docstrings use LaTeX syntax for technical clarity.
