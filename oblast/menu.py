"""Main menu and help screen."""

from __future__ import annotations

import sys
import time

from . import DEV, SITE
from .actions import action_blind, action_differential, action_dry_run, action_header_inject, action_multi_param, action_payloads, action_quick, action_scan
from .deps import HAVE_REQ, requests
from .identity import _norm_version
from .ui import C, SEP, _warn, clear, color, pause, show_banner


HELP_TEXT = f"""
  ╔════════════════════════════════════════════════════════════╗
  ║                 OBlast v{_norm_version()} — HELP                     ║
  ╠════════════════════════════════════════════════════════════╣
  ║                                                            ║
  ║  ┌─ PURPOSE                                                ║
  ║  │  OBlast tests for OS Command Injection (CMDi)           ║
  ║  │  vulnerabilities. AUTHORISED TESTING ONLY.             ║
  ║                                                            ║
  ║  ┌─ MODULES                                                ║
  ║  │  1  Full Scan      — echo-marker, concurrent probing    ║
  ║  │  2  Blind Scan     — time-based sleep detection         ║
  ║  │  3  Header Inject  — User-Agent/Referer/X-* headers     ║
  ║  │  4  Quick Inject   — single payload, instant result     ║
  ║  │  5  Payload Browser— view / export all payload sets     ║
  ║  │  6  Dry-Run        — preview payloads, NO network I/O   ║
  ║  │  7  Multi-Param    — test every query parameter         ║
  ║  │  8  Differential   — size/status/timing heuristics      ║
  ║                                                            ║
  ║  ┌─ DETECTION METHODS                                      ║
  ║  │  Echo-marker   inject markers, extract cmd output       ║
  ║  │  Time-based    measure sleep/ping delay (blind CMDi)    ║
  ║                                                            ║
  ║  ┌─ DELIMITERS                                             ║
  ║  │  Unix    : ; && || | \\n %0a `...`                       ║
  ║  │  Windows : & ^ ^^ timeout ping                          ║
  ║  │  Encoded : %3b %26%26 %7c %0a %253b                     ║
  ║                                                            ║
  ║  ┌─ WAF BYPASS                                             ║
  ║  │  IFS substitution   ${{IFS}} $IFS$9 %09                 ║
  ║  │  Hex encoding        $'\\x69\\x64'                       ║
  ║  │  String concat       c''at  i''d  who''ami              ║
  ║  │  Backslash escape    c\\at /etc/passwd                   ║
  ║                                                            ║
  ║  ┌─ FEATURES                                               ║
  ║  │  Proxy support       Burp Suite / ZAP passthrough       ║
  ║  │  Cookie forwarding   session-aware scanning             ║
  ║  │  Concurrent scan     threaded parallel probing          ║
  ║  │  JSON/TXT/MD export  structured machine-readable reports║
  ║  │  Dry-run mode        preview without sending requests   ║
  ║  │  Multi-param scan    all query keys in one pass         ║
  ║  │  Differential probe  response anomaly heuristics        ║
  ║  │  NO_COLOR env var    pipe-safe / CI-friendly output     ║
  ║  │  CLI mode            non-interactive / scriptable       ║
  ║                                                            ║
  ║  ┌─ CLI USAGE                                              ║
  ║  │  oblast scan  -u URL -p PARAM [-c CMD]                  ║
  ║  │  oblast blind -u URL -p PARAM [-s SECS]                 ║
  ║  │  oblast quick -u URL -p PARAM -c CMD --delim ";"        ║
  ║                                                            ║
  ║  ┌─ REQUIREMENTS                                           ║
  ║  │  pip install requests                                   ║
  ║                                                            ║
  ║  ┌─ OUTPUT  →  ~/.local/share/oblast/reports/             ║
  ╚════════════════════════════════════════════════════════════╝
"""




def show_help() -> None:
    show_banner()
    print(color(HELP_TEXT, C.CYAN))
    pause()


def main_menu() -> None:
    while True:
        show_banner()

        req_s = (color("✔ requests installed", C.GREEN)
                  if HAVE_REQ
                  else color("✘ pip install requests  (required)", C.RED))
        print(f"  {req_s}")
        print()

        items = [
            ("1", "Full Scan",        "echo-marker output extraction"),
            ("2", "Blind Injection",  "sleep-based time delay detection"),
            ("3", "Header Injection", "User-Agent / Referer / X-* headers"),
            ("4", "Quick Inject",     "single payload — fast result"),
            ("5", "Payload Browser",  "view / export delimiter library"),
            ("6", "Dry-Run Preview",  "build payloads — no network I/O"),
            ("7", "Multi-Param Scan", "test all query parameters"),
            ("8", "Differential",     "size / status / timing heuristics"),
        ]
        for key, name, desc in items:
            print(f"  {color(f'[{key}]', C.RED)}"
                  f"  {color(name, C.WHITE):<24}"
                  f"  {color(f'─ {desc}', C.DIM)}")

        print()
        print(f"  {color('[H]', C.YELLOW)}  {color('Help', C.YELLOW)}"
              f"                            "
              f"{color('[X]', C.RED)}  {color('Exit', C.RED)}")
        print()
        print(SEP)

        try:
            choice = input(color("[»] Select: ", C.CYAN)).strip().upper()
        except (KeyboardInterrupt, EOFError):
            choice = "X"

        dispatch = {
            "1": action_scan,
            "2": action_blind,
            "3": action_header_inject,
            "4": action_quick,
            "5": action_payloads,
            "6": action_dry_run,
            "7": action_multi_param,
            "8": action_differential,
            "H": show_help,
        }
        if choice in dispatch:
            dispatch[choice]()
        elif choice in ("X", "Q", "0"):
            clear()
            print(color(
                f"\n  [✔] OBlast closed.  {DEV}  ·  {SITE}\n",
                C.CYAN))
            sys.exit(0)
        else:
            _warn("Invalid choice.")
            time.sleep(0.5)
