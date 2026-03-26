"""Threat detector helpers: blacklists and honey objects."""
from __future__ import annotations

from typing import Iterable, Tuple


def detect_honey_object_access(accessed_resources: Iterable[str], honey_objects: set[str]) -> Tuple[bool, str]:
    """Return detection status and reasoning."""
    touched = sorted(set(accessed_resources).intersection(honey_objects))
    if touched:
        return True, f"Honey Object touched: {', '.join(touched)}"
    return False, "No honey object interaction"


def threat_intel_risk(source_ip: str, blacklist_ips: set[str]) -> tuple[float, str]:
    """Score threat intel from static blacklist context."""
    if source_ip in blacklist_ips:
        return 90.0, "Source IP appears on threat blacklist"
    return 5.0, "Source IP not in blacklist"
