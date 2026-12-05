"""Runtime configuration and report directory."""

from __future__ import annotations

import os
from pathlib import Path

from . import SITE, TOOL, VERSION


_XDG_DATA  = Path(os.environ.get("XDG_DATA_HOME",
                                   Path.home() / ".local" / "share"))


REPORT_DIR = _XDG_DATA / "oblast" / "reports"


TIMEOUT    = 15


UA         = f"Mozilla/5.0 ({TOOL}/v{VERSION.lstrip('v')}; +{SITE})"


MAX_WORKERS = 8


MAX_REQUESTS = 500
