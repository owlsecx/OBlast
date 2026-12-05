"""Colours, banner, prompts and status printers."""

from __future__ import annotations

import os
import sys

from . import DEV, SITE, TOOL
from .identity import _norm_version


_NO_COLOR = (
    not sys.stdout.isatty()
    or os.environ.get("NO_COLOR", "") != ""
    or os.environ.get("TERM", "") == "dumb"
)


class C:
    RED     = "" if _NO_COLOR else "\033[91m"
    GREEN   = "" if _NO_COLOR else "\033[92m"
    YELLOW  = "" if _NO_COLOR else "\033[93m"
    CYAN    = "" if _NO_COLOR else "\033[96m"
    WHITE   = "" if _NO_COLOR else "\033[97m"
    BOLD    = "" if _NO_COLOR else "\033[1m"
    RESET   = "" if _NO_COLOR else "\033[0m"
    MAGENTA = "" if _NO_COLOR else "\033[95m"
    BLUE    = "" if _NO_COLOR else "\033[94m"
    DIM     = "" if _NO_COLOR else "\033[2m"
    ORANGE  = "" if _NO_COLOR else "\033[38;5;208m"


def color(text: str, clr: str) -> str:
    return f"{clr}{text}{C.RESET}"


def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def pause() -> None:
    input(color("\n[↩] Press Enter to return to main menu…", C.YELLOW))


SEP  = color("─" * 66, C.CYAN)


SEP2 = color("═" * 66, C.RED)


def _ok(msg: str)   -> None: print(f"  {color('[✔]', C.GREEN)}  {msg}")


def _warn(msg: str) -> None: print(f"  {color('[!]', C.ORANGE)}  {msg}")


def _err(msg: str)  -> None: print(f"  {color('[✘]', C.RED)}  {msg}")


def _info(msg: str) -> None: print(f"  {color('[*]', C.CYAN)}  {msg}")


def _pwn(msg: str)  -> None: print(f"  {color('[VULN]', C.RED + C.BOLD)}  {msg}")


def _hit(label: str, value, col: str = C.WHITE) -> None:
    print(color(f"  {label:<24}", C.DIM) + color(str(value), col))


def show_banner() -> None:
    clear()
    print(color(r"""
  ██████╗ ██████╗ ██╗      █████╗ ███████╗████████╗
 ██╔═══██╗██╔══██╗██║     ██╔══██╗██╔════╝╚══██╔══╝
 ██║   ██║██████╔╝██║     ███████║███████╗   ██║
 ██║   ██║██╔══██╗██║     ██╔══██║╚════██║   ██║
 ╚██████╔╝██████╔╝███████╗██║  ██║███████║   ██║
  ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝   ╚═╝""", C.RED))
    print(color(f"  {TOOL}", C.RED + C.BOLD) +
          color(f"  —  OS Command Injection Scanner  v{_norm_version()}", C.WHITE))
    print(color(f"  {DEV}", C.CYAN) + color(f"  ·  {SITE}", C.CYAN))
    print(SEP)


def _ask(prompt: str, default: str = "") -> str:
    suffix = color(f" [{default}]", C.DIM) if default else ""
    try:
        raw = input(
            color(f"[»] {prompt}", C.CYAN) + suffix + color(": ", C.CYAN)
        ).strip()
    except (KeyboardInterrupt, EOFError):
        print()
        return default
    return raw if raw else default


def _confirm(prompt: str, default: str = "y") -> bool:
    return _ask(prompt, default).lower() == "y"
