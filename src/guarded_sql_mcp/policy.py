"""The policy: which tables the agent may read, and what is hidden inside them."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

import yaml

from guarded_sql_mcp.errors import PolicyError

TableKey = tuple[str, str]

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ACTIONS = ("mask", "deny")


@dataclass(frozen=True)
class Limits:
    max_rows: int
    timeout_seconds: float


@dataclass(frozen=True)
class TableRule:
    schema: str
    name: str
    row_filter: str | None
    masked: frozenset[str]
    denied: frozenset[str]

    @property
    def key(self) -> TableKey:
        return (self.schema, self.name)


@dataclass(frozen=True)
class Policy:
    limits: Limits
    tables: Mapping[TableKey, TableRule]


def _mapping(value: object, where: str, allowed: tuple[str, ...] | None = None) -> dict:
    """Return ``value`` as a dict, refusing keys that are not expected.

    Unknown keys are errors because a misspelled key would otherwise drop a rule silently.
    """
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"{where} must be a mapping")
    unknown = [k for k in value if allowed is not None and k not in allowed]
    if unknown:
        raise PolicyError(f"{where} has unknown key(s): {', '.join(map(str, unknown))}")
    return value


def _positive(limits: dict, key: str) -> int | float:
    value = limits.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise PolicyError(f"limits.{key} must be a number above zero")
    return value


def _limits(raw: object) -> Limits:
    limits = _mapping(raw, "limits", ("max_rows", "timeout_seconds"))
    max_rows = _positive(limits, "max_rows")
    if not isinstance(max_rows, int):
        raise PolicyError("limits.max_rows must be a whole number")
    return Limits(max_rows=max_rows, timeout_seconds=_positive(limits, "timeout_seconds"))


def _columns(raw: object, where: str) -> dict[str, frozenset[str]]:
    by_action: dict[str, set[str]] = {action: set() for action in _ACTIONS}
    seen: set[str] = set()
    for column, action in _mapping(raw, f"{where}.columns").items():
        name = str(column).lower()
        if action not in _ACTIONS:
            raise PolicyError(f"{where}.columns.{column}: unknown action {action!r}")
        if name in seen:
            raise PolicyError(f"{where}.columns lists {name} more than once")
        seen.add(name)
        by_action[action].add(name)
    return {action: frozenset(names) for action, names in by_action.items()}


def _table(full_name: object, raw: object) -> TableRule:
    parts = str(full_name).split(".")
    if len(parts) != 2 or not all(_IDENTIFIER.fullmatch(part) for part in parts):
        raise PolicyError(f"table name {full_name!r} must look like schema.table")
    where = f"tables.{full_name}"
    entry = _mapping(raw, where, ("row_filter", "columns"))
    row_filter = entry.get("row_filter")
    if row_filter is not None and not isinstance(row_filter, str):
        raise PolicyError(f"{where}.row_filter must be text")
    columns = _columns(entry.get("columns"), where)
    return TableRule(
        schema=parts[0].lower(),
        name=parts[1].lower(),
        row_filter=row_filter,
        masked=columns["mask"],
        denied=columns["deny"],
    )


def parse_policy(raw: object) -> Policy:
    """Turn the loaded YAML into a policy, refusing anything it does not understand."""
    top = _mapping(raw, "the policy", ("limits", "tables"))
    rules = [_table(name, entry) for name, entry in _mapping(top.get("tables"), "tables").items()]
    return Policy(
        limits=_limits(top.get("limits")),
        tables=MappingProxyType({rule.key: rule for rule in rules}),
    )


def load_policy(path: Path) -> Policy:
    with path.open(encoding="utf-8") as handle:
        return parse_policy(yaml.safe_load(handle))
