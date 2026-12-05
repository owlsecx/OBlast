"""Optional third-party dependency (requests) loaded tolerantly."""

from __future__ import annotations

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    HAVE_REQ = True
except ImportError:
    requests = None  # type: ignore[assignment]
    urllib3 = None   # type: ignore[assignment]
    HAVE_REQ = False
