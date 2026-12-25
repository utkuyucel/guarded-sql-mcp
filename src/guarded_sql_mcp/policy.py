"""The policy: which tables the agent may read, and what is hidden inside them."""

from __future__ import annotations

import re
import string
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

import yaml

from guarded_sql_mcp.errors import PolicyError

TableKey = tuple[str, str]

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SMALL_LETTERS = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_ACTIONS = ("mask", "deny")
# The longest wait Python can time. A timer set above it never fires.
_HIGHEST_LIMIT = threading.TIMEOUT_MAX


def fold(name: str) -> str:
    """The name in small letters the way DuckDB compares names, which is for A to Z only."""
    return name.translate(_SMALL_LETTERS)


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
    is_number = isinstance(value, (int, float)) and not isinstance(value, bool)
    # Written this way round, "not a number" (.nan) is refused as well.
    if not is_number or not 0 < value <= _HIGHEST_LIMIT:
        raise PolicyError(f"limits.{key} must be a number above zero, up to {_HIGHEST_LIMIT:.0f}")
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
    for key, value in entry.items():
        if value is None:
            # A rule somebody began to write. Reading it as "no rule" would show everything.
            raise PolicyError(f"{where}.{key} is empty; leave the line out if there is no rule")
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
    rules: dict[TableKey, TableRule] = {}
    for name, entry in _mapping(top.get("tables"), "tables").items():
        rule = _table(name, entry)
        if rule.key in rules:
            raise PolicyError(f"tables lists {'.'.join(rule.key)} more than once")
        rules[rule.key] = rule
    return Policy(limits=_limits(top.get("limits")), tables=MappingProxyType(rules))


class _Loader(yaml.SafeLoader):
    """Refuses a key that is not text, and a key written twice.

    YAML reads no, 007 and 2024.10 as other values, so the rule could land on another column. Of
    a key that comes twice it keeps the last and drops the first with its rules.
    """

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        merges = [key for key, _ in node.value if key.tag == "tag:yaml.org,2002:merge"]
        if len(merges) > 1:
            line = merges[1].start_mark.line + 1
            raise PolicyError(f"the policy has << twice, again on line {line}; use one: [*a, *b]")
        super().flatten_mapping(node)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        # Bring in what "<<" merges first, so that a merged rule cannot be dropped either.
        self.flatten_mapping(node)
        seen: set[str] = set()
        for key in (key for key, _ in node.value if isinstance(key, yaml.ScalarNode)):
            line = key.start_mark.line + 1
            if key.tag != "tag:yaml.org,2002:str":
                raise PolicyError(f"put {key.value} on line {line} of the policy in quotes")
            if key.value in seen:
                raise PolicyError(f"the policy has {key.value} twice, again on line {line}")
            seen.add(key.value)
        return super().construct_mapping(node, deep)


def load_policy(path: Path) -> Policy:
    try:
        with path.open(encoding="utf-8") as handle:
            raw = yaml.load(handle, _Loader)
    except PolicyError:
        raise
    except (OSError, UnicodeDecodeError) as error:
        raise PolicyError(f"the policy file could not be read: {error}") from error
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        reason = " ".join(str(error).split())
        raise PolicyError(f"the policy file is not valid YAML: {reason}") from error
    return parse_policy(raw)
