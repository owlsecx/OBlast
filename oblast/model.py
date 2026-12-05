"""The Finding dataclass."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime


@dataclass
class Finding:
    url:         str
    method:      str
    param:       str
    delimiter:   str
    payload:     str
    cmd:         str
    output:      str
    technique:   str
    elapsed_ms:  float
    status_code: int  = 0
    ts:          str  = field(
        default_factory=lambda: datetime.now().strftime("%H:%M:%S"))

    def to_dict(self) -> dict:
        return asdict(self)
