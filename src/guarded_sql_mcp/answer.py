"""What the agent gets for a query, as text."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass

from guarded_sql_mcp.engine import QueryResult
from guarded_sql_mcp.errors import QueryFailed

# Characters, and as many bytes, because JSON is written in ASCII here.
MAX_LENGTH = 10_000_000
TOO_LARGE = f"the answer is larger than {MAX_LENGTH // 1_000_000} MB; ask for less"


@dataclass(frozen=True)
class Answer:
    """The text, and what the audit log says about it."""

    text: str
    row_count: int
    truncated: bool


def _plain(value: object) -> object:
    """A value as JSON can carry it. Dates, decimals and the like become text."""
    if isinstance(value, float) and not math.isfinite(value):
        # JSON has no word for NaN or infinity, and one of them makes the answer unreadable.
        return str(value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    return str(value)


def write_out(result: QueryResult) -> Answer:
    row_count = len(result.rows)
    text = json.dumps(
        {
            "columns": list(result.columns),
            "rows": _plain(result.rows),
            "row_count": row_count,
            "truncated": result.truncated,
        }
    )
    if len(text) > MAX_LENGTH:
        raise QueryFailed(TOO_LARGE)
    return Answer(text, row_count, result.truncated)
