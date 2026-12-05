"""Interactive target and session-option collection."""

from __future__ import annotations

from urllib.parse import urlparse, parse_qs
from typing import Optional

from .identity import _validate_url
from .ui import C, _ask, _err, _info, color


def _collect_target(
        default_url: str = "http://target.com/page.php?id=1",
        allow_header: bool = False,
) -> tuple[str, str, str]:
    """Prompt for URL, parameter, method. Returns (url, param, method)."""
    url = _ask("Target URL", default_url)
    if not url:
        return "", "", ""
    if not _validate_url(url):
        _err("URL must be http(s)://host/... — rejected.")
        return "", "", ""
    auto = list(parse_qs(urlparse(url).query).keys())
    if auto:
        _info(f"Detected params: {color(', '.join(auto), C.CYAN)}")
    param = _ask("Parameter", auto[0] if auto else "id")

    print()
    opts = (f"  {color('[1]', C.GREEN)} GET"
            f"  {color('[2]', C.GREEN)} POST")
    if allow_header:
        opts += f"  {color('[3]', C.GREEN)} Header"
    print(opts)
    m_map: dict[str, str] = {"1": "GET", "2": "POST"}
    if allow_header:
        m_map["3"] = "HEADER"
    method = m_map.get(_ask("Method", "1"), "GET")
    return url, param, method


def _collect_session_opts() -> tuple[Optional[str], Optional[str]]:
    """Optionally collect proxy and cookies."""
    print()
    proxy   = _ask("Proxy (blank = none)", "") or None
    cookies = _ask("Cookies (blank = none)", "") or None
    return proxy, cookies
