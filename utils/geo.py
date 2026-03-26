"""Geolocation and geovelocity calculations."""
from __future__ import annotations

import math
from datetime import datetime

EARTH_RADIUS_KM = 6371.0


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r"""Compute spherical distance in kilometers.

    Uses the Haversine formula:
    \[
    d = 2R \arcsin\left(\sqrt{\sin^2\left(\frac{\Delta\phi}{2}\right) +
    \cos(\phi_1)\cos(\phi_2)\sin^2\left(\frac{\Delta\lambda}{2}\right)}\right)
    \]
    """
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)

    a = (
        math.sin(d_phi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2) ** 2
    )
    c = 2 * math.asin(math.sqrt(a))
    return EARTH_RADIUS_KM * c


def geovelocity_kmph(distance_km: float, t1: datetime, t2: datetime) -> float:
    r"""Compute geovelocity in km/h using:
    \[
    V = \frac{d}{t_2 - t_1}
    \]
    where time delta is converted to hours.
    """
    delta_seconds = max((t2 - t1).total_seconds(), 1.0)
    delta_hours = delta_seconds / 3600.0
    return distance_km / delta_hours
