"""TXT / JSON / Markdown report export."""

from __future__ import annotations

import json
from datetime import datetime

from . import DEV, SITE, TOOL
from .config import REPORT_DIR
from .identity import _norm_version
from .model import Finding
from .ui import C, _ask, _confirm, _ok, color


def _save_report(url: str, findings: list[Finding],
                  ts: str, tested: int,
                  fmt: str = "txt") -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if fmt == "md":
        out = REPORT_DIR / f"oblast_report_{stamp}.md"
        lines = [
            f"# {TOOL} v{_norm_version()} Report",
            f"",
            f"- **Author:** {DEV} ({SITE})",
            f"- **Target:** `{url}`",
            f"- **Started:** {ts}",
            f"- **Tested:** {tested} payloads",
            f"- **Findings:** {len(findings)}",
            "",
        ]
        for i, f in enumerate(findings, 1):
            lines += [
                f"## Finding #{i}",
                f"- Method: `{f.method}`  Param: `{f.param}`",
                f"- Technique: {f.technique}  Delimiter: `{f.delimiter}`",
                f"- Command: `{f.cmd}`  Elapsed: {f.elapsed_ms:.0f}ms  HTTP: {f.status_code}",
                f"- Payload: `{f.payload[:200]}`",
                "",
                "```",
                *f.output.splitlines()[:50],
                "```",
                "",
            ]
        out.write_text("\n".join(lines), encoding="utf-8")
        _ok(f"Report saved → {out}")
        return

    if fmt == "json":
        out = REPORT_DIR / f"oblast_report_{stamp}.json"
        data = {
            "tool":     TOOL,
            "version":  _norm_version(),
            "author":   DEV,
            "site":     SITE,
            "target":   url,
            "started":  ts,
            "tested":   tested,
            "findings": [f.to_dict() for f in findings],
        }
        out.write_text(
            json.dumps(data, indent=2, ensure_ascii=False),
            encoding="utf-8")
    else:
        out = REPORT_DIR / f"oblast_report_{stamp}.txt"
        lines = [
            f"{TOOL} v{_norm_version()}  ·  {DEV}  ·  {SITE}",
            "=" * 66,
            f"Target   : {url}",
            f"Started  : {ts}",
            f"Tested   : {tested} payloads",
            f"Findings : {len(findings)}",
            "=" * 66,
            "",
        ]
        for i, f in enumerate(findings, 1):
            lines += [
                f"── Finding #{i} {'─' * 44}",
                f"  Timestamp : {f.ts}",
                f"  Method    : {f.method}",
                f"  Param     : {f.param}",
                f"  Delimiter : {f.delimiter}",
                f"  Technique : {f.technique}",
                f"  Command   : {f.cmd}",
                f"  Elapsed   : {f.elapsed_ms:.0f}ms",
                f"  HTTP      : {f.status_code}",
                f"  Payload   : {f.payload}",
                "",
                "  Output:",
            ]
            for line in f.output.splitlines()[:50]:
                lines.append(f"    {line}")
            lines.append("")
        lines += ["─" * 66, f"{TOOL}  ·  {DEV}  ·  {SITE}"]
        out.write_text("\n".join(lines), encoding="utf-8")

    _ok(f"Report saved → {out}")


def _ask_save_report(url: str, findings: list[Finding],
                      ts: str, tested: int) -> None:
    if not _confirm("Save report? (y/n)", "y"):
        return
    print(f"  {color('[1]', C.GREEN)} TXT"
          f"  {color('[2]', C.GREEN)} JSON"
          f"  {color('[3]', C.GREEN)} Markdown"
          f"  {color('[4]', C.GREEN)} All")
    fmt_choice = _ask("Format", "1")
    fmts = {"1": ["txt"], "2": ["json"], "3": ["md"],
            "4": ["txt", "json", "md"]}.get(fmt_choice, ["txt"])
    for fmt in fmts:
        _save_report(url, findings, ts, tested, fmt)
