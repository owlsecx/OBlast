"""HTTP engine: session, injection, send, marker extraction."""

from __future__ import annotations

import re
import time
import threading
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse
from typing import Optional

from .config import TIMEOUT, UA
from .deps import requests
from .ui import C, _err, color


def _session(proxy: Optional[str] = None,
             cookies: Optional[str] = None) -> "requests.Session":
    s = requests.Session()
    s.headers.update({
        "User-Agent":      UA,
        "Accept":          "text/html,application/xhtml+xml,*/*;q=0.9",
        "Accept-Language": "en-US,en;q=0.9",
    })
    s.verify = False
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    if cookies:
        for pair in cookies.split(";"):
            pair = pair.strip()
            if "=" in pair:
                k, _, v = pair.partition("=")
                s.cookies.set(k.strip(), v.strip())
    return s


def _inject_get_url(url: str, param: str, payload: str) -> str:
    """Rebuild a GET URL injecting the raw payload into the target parameter."""
    parsed  = urlparse(url)
    qp      = parse_qs(parsed.query, keep_blank_values=True)
    qp[param] = [payload]
    # Use raw (non-encoded) injection — intentional for CMDi testing
    new_query = urlencode(
        {k: v[0] for k, v in qp.items()},
        quote_via=lambda s, safe, encoding, errors: s,
    )
    return urlunparse(parsed._replace(query=new_query))


def _send(session: "requests.Session",
          url:     str,
          method:  str,
          param:   str,
          payload: str,
          extra_headers: Optional[dict] = None,
          timeout: int = TIMEOUT,
          *,
          quiet: bool = False,
          ) -> tuple[Optional["requests.Response"], float]:
    """
    Fire a single request with the injected payload.
    Returns (response | None, elapsed_ms).
    """
    hdrs = dict(extra_headers) if extra_headers else {}
    t0   = time.perf_counter()
    resp: Optional["requests.Response"] = None
    try:
        if method == "GET":
            req_url = _inject_get_url(url, param, payload)
            resp = session.get(req_url, timeout=timeout,
                               headers=hdrs, allow_redirects=True)
        elif method == "POST":
            resp = session.post(url, timeout=timeout,
                                data={param: payload},
                                headers=hdrs, allow_redirects=True)
        elif method == "HEADER":
            hdrs[param] = payload
            resp = session.get(url, timeout=timeout,
                               headers=hdrs, allow_redirects=True)
    except requests.exceptions.Timeout:
        pass
    except requests.exceptions.ConnectionError as exc:
        if not quiet:
            _err(f"Connection error: {exc}")
    except requests.exceptions.RequestException as exc:
        if not quiet:
            _err(f"Request error: {exc}")

    elapsed = (time.perf_counter() - t0) * 1000
    return resp, elapsed


def _extract_between(body: str, mark_s: str, mark_e: str) -> Optional[str]:
    """Extract text between two echo markers, stripping HTML tags."""
    si = body.find(mark_s)
    ei = body.find(mark_e)
    if si == -1 or ei <= si:
        return None
    raw = body[si + len(mark_s):ei]
    return re.sub(r"<[^>]+>", "", raw).strip()


def _make_markers() -> tuple[str, str]:
    ts = str(int(time.time()))[-8:]
    return f"OBLAST_S_{ts}", f"OBLAST_E_{ts}"


def _make_echo_payload(delim: str, cmd: str,
                        mark_s: str, mark_e: str,
                        prefix: str = "1") -> str:
    return (f"{prefix}{delim}echo {mark_s}"
            f"{delim}{cmd}"
            f"{delim}echo {mark_e}")


_print_lock = threading.Lock()


def _progress(delim: str, elapsed: float, hit: bool = False) -> None:
    with _print_lock:
        if hit:
            print(f"\r  {color('[VULN]', C.RED + C.BOLD)}"
                  f"  {color(repr(delim), C.YELLOW)}"
                  f"  {color(f'{elapsed:.0f}ms', C.DIM)}")
        else:
            print(f"\r  {color('[ ]', C.DIM)}"
                  f"  {color(repr(delim)[:32], C.DIM)}"
                  f"  {color(f'{elapsed:.0f}ms', C.DIM)}"
                  f"        ",
                  end="", flush=True)
