"""The audit log: one JSON line per request, for the person who runs the server."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path


class AuditLog:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        # A log that cannot be written has to stop the start, not the first answer.
        path.open("a", encoding="utf-8").close()

    def record(self, **fields: object) -> None:
        line = json.dumps({"ts": datetime.now(UTC).isoformat(), **fields}, default=str)
        with self._lock, self._path.open("a", encoding="utf-8") as file:
            file.write(line + "\n")
