"""Hardware DNA utilities: NTP clock-skew and TCP stack fingerprinting."""
from __future__ import annotations

import hashlib
import socket
import time
from typing import Any, Dict, Iterable, Tuple

import ntplib


def ntp_clock_skew_ms(ntp_server: str = "pool.ntp.org", timeout: float = 0.2) -> tuple[float, str]:
    """Estimate local clock skew in ms compared to an NTP source.

    \[
    \mathrm{Skew}_{ms} = (t_{local} - t_{ntp}) \cdot 1000
    \]
    """
    client = ntplib.NTPClient()
    start = time.time()
    try:
        response = client.request(ntp_server, version=3, timeout=timeout)
        local_now = time.time()
        skew_ms = (local_now - response.tx_time) * 1000.0
        return skew_ms, f"NTP skew sampled in {(time.time() - start) * 1000:.2f}ms"
    except (ntplib.NTPException, socket.timeout, OSError) as exc:
        return 0.0, f"NTP unavailable ({type(exc).__name__}); using fallback skew"


def tcp_stack_fingerprint(
    tcp_window_size: int,
    tcp_options: Iterable[Tuple[str, Any]] | None,
    ttl: int = 64,
) -> Dict[str, Any]:
    """Create deterministic TCP stack fingerprint features from packet metadata."""
    opts = list(tcp_options or [])
    option_signature = ";".join(f"{k}:{v}" for k, v in opts)
    raw = f"w={tcp_window_size}|ttl={ttl}|opts={option_signature}"
    fingerprint_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return {
        "tcp_window_size": tcp_window_size,
        "tcp_option_count": len(opts),
        "tcp_option_signature": option_signature,
        "ttl": ttl,
        "fingerprint_hash": fingerprint_hash,
    }


def hardware_dna_risk(
    baseline_hash: str | None,
    candidate_hash: str,
    clock_skew_ms: float,
) -> tuple[float, str]:
    """Compute hardware DNA mismatch risk combining stack hash and skew.

    \[
    R_{dna} = 0.6\cdot R_{stack} + 0.4\cdot R_{clock}
    \]
    """
    stack_risk = 5.0 if baseline_hash in (None, candidate_hash) else 90.0

    abs_skew = abs(clock_skew_ms)
    if abs_skew < 20:
        clock_risk = 5.0
    elif abs_skew < 50:
        clock_risk = 35.0
    elif abs_skew < 120:
        clock_risk = 65.0
    else:
        clock_risk = 90.0

    risk = 0.6 * stack_risk + 0.4 * clock_risk
    return risk, f"Hardware DNA stack_risk={stack_risk:.1f}, clock_risk={clock_risk:.1f}"
