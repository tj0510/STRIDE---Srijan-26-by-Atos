"""Security helpers for API request authentication."""
from __future__ import annotations

import os
from typing import Any, Dict

import jwt
from fastapi import HTTPException, status


JWT_ALGO = "HS256"


def verify_bearer_token(auth_header: str | None) -> Dict[str, Any]:
    """Validate Authorization bearer token when API secret is configured.

    If `ADAPTIVE_TRUST_API_JWT_SECRET` is not set, auth is treated as disabled.
    """
    secret = os.getenv("ADAPTIVE_TRUST_API_JWT_SECRET")
    if not secret:
        return {"auth": "disabled"}

    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid bearer token",
        )

    token = auth_header.split(" ", 1)[1].strip()
    try:
        payload = jwt.decode(token, secret, algorithms=[JWT_ALGO])
        return payload
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Token validation failed: {type(exc).__name__}",
        ) from exc
