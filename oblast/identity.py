"""Version string and target-URL validation."""

from __future__ import annotations

from urllib.parse import urlparse

from . import VERSION


def _norm_version() -> str:
    return VERSION.lstrip("v")


def _validate_url(url: str) -> bool:
    """Allow only http/https absolute URLs (authorised testing targets)."""
    try:
        p = urlparse(url.strip())
    except Exception:
        return False
    if p.scheme not in ("http", "https"):
        return False
    if not p.netloc:
        return False
    # Block obvious local file / dangerous schemes already covered by scheme check
    host = (p.hostname or "").lower()
    if host in ("",):
        return False
    return True
