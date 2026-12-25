"""Layer 4: the database connection, locked down, with its own checks before it runs anything.

DuckDB's manual says these settings are defense in depth and not a substitute for a sandbox.
The engine is the last layer here, not the only one.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from pathlib import Path

import duckdb

from guarded_sql_mcp.catalog import TableInfo, read_catalog, reserved_names, stored_functions
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.guard import (
    NOT_AVAILABLE,
    ONLY_SELECT,
    TOO_DEEP,
    TableView,
    is_reserved_name,
)
from guarded_sql_mcp.policy import Limits, Policy, TableKey

MEMORY_LIMIT = "512MB"
NOT_APPROVED = "the query reads a table that was not approved"

# The lock goes last. After it no setting can be changed back until the process restarts.
_LOCKDOWN = (
    "SET autoload_known_extensions = false",
    "SET autoinstall_known_extensions = false",
    "SET allow_community_extensions = false",
    f"SET memory_limit = '{MEMORY_LIMIT}'",
    # This step looks at hidden rows too, and what it finds decides the order of unsorted rows.
    "SET disabled_optimizers = 'statistics_propagation'",
    "SET enable_external_access = false",
    "SET disabled_filesystems = 'LocalFileSystem'",
    "SET lock_configuration = true",
)
# By its bare name, a query then finds built-in functions, types and views, and nothing stored.
_BUILT_INS_ONLY = "SET search_path = 'system.main'"
# What rows can come from in the engine's syntax tree, besides subqueries, joins and VALUES.
_SOURCES = ("BASE_TABLE", "TABLE_FUNCTION", "SHOW_REF", "PIVOT")
# Raised before any row is read, and their first line is about the text of the query. Every other
# engine error can quote a value from the data, so only its type is passed on.
_SAFE_TO_SHOW = (duckdb.BinderException, duckdb.ParserException)
# Unless that line quotes a whole subquery. In the text that runs, it holds the policy.
_QUOTED_SUBQUERY = "(SELECT "


@dataclass(frozen=True)
class QueryResult:
    columns: tuple[str, ...]
    rows: tuple[tuple, ...]
    truncated: bool


def _is_harmless(source: dict) -> bool:
    """True for a WITH name the guard gave out and for UNNEST. Neither reads anything stored."""
    if source["type"] == "TABLE_FUNCTION":
        return source["function"].get("function_name") == "unnest"
    bare = not (source.get("catalog_name") or source.get("schema_name"))
    return source["type"] == "BASE_TABLE" and bare and is_reserved_name(source["table_name"])


def _outside(tree: object, placed: list[object]) -> Iterator[dict]:
    """The parts of a syntax tree that the agent wrote: all but the ``placed`` subqueries."""
    todo = [tree]
    while todo:
        node = todo.pop()
        if isinstance(node, list):
            todo.extend(node)
        elif isinstance(node, dict) and node not in placed:
            yield node
            todo.extend(node.values())


class Engine:
    def __init__(self, path: Path, limits: Limits) -> None:
        self._limits = limits
        self._lock = threading.Lock()
        self._con = duckdb.connect(str(path), read_only=True)
        for setting in _LOCKDOWN:
            self._con.execute(setting)
        self._stored = stored_functions(self._con)

    def close(self) -> None:
        self._con.close()

    def read_catalog(self, policy: Policy) -> dict[TableKey, TableInfo]:
        with self._lock:
            return read_catalog(self._con, policy)

    def reserved_names(self, prefix: str) -> list[str]:
        with self._lock:
            return reserved_names(self._con, prefix)

    def run(self, sql: str, approved: Collection[TableView]) -> QueryResult:
        """Run one SELECT that reads the ``approved`` views and nothing else, within the limits."""
        with self._lock:
            try:
                self._check(sql, approved)
                return self._fetch(sql)
            except duckdb.Error as error:
                raise self._failure(error) from error

    def _check(self, sql: str, approved: Collection[TableView]) -> None:
        """Refuse on the engine's own reading of the text, whatever the guard made of it."""
        kinds = [statement.type for statement in self._con.extract_statements(sql)]
        if kinds != [duckdb.StatementType.SELECT]:
            raise Rejected(ONLY_SELECT)
        # An approved table counts only as the policy's own subquery, rules and all.
        placed = [self._syntax_tree(view.sql) for view in approved]
        for node in _outside(self._syntax_tree(sql), placed):
            # A macro can read any table, and stored as "sum" it stands in for the real one.
            name = node.get("function_name")
            if name in self._stored:
                raise Rejected(NOT_AVAILABLE.format(kind="function", name=name))
            # Types can be stored as well, and an ENUM is a list of values. A built-in type is
            # written without a schema.
            if node.get("type_name") and (node.get("schema") or node.get("catalog")):
                raise Rejected(NOT_AVAILABLE.format(kind="type", name=node["type_name"]))
            if node.get("type") in _SOURCES and not _is_harmless(node):
                raise Rejected(NOT_APPROVED)

    def _syntax_tree(self, select: str) -> object:
        """What DuckDB's own parser makes of a SELECT, without the positions in the text."""

        def without_position(node: dict) -> dict:
            node.pop("query_location", None)
            return node

        # The full name, so that a macro stored in the database cannot stand in for it.
        ask = "SELECT system.main.json_serialize_sql(?)"
        (text,) = self._con.execute(ask, [select]).fetchone()
        try:
            read = json.loads(text, object_hook=without_position)
        except RecursionError as error:
            raise Rejected(TOO_DEEP) from error
        if read["error"]:
            raise Rejected(ONLY_SELECT)
        return read["statements"][0]["node"]

    def _fetch(self, sql: str) -> QueryResult:
        cap = self._limits.max_rows
        cursor = self._con.cursor()
        # Some calls look like a column in the syntax tree, such as current_schema. The check could
        # not see that a stored macro has taken that name.
        cursor.execute(_BUILT_INS_ONLY)
        timer = threading.Timer(self._limits.timeout_seconds, cursor.interrupt)
        timer.start()
        try:
            cursor.execute(sql)
            columns = tuple(column[0] for column in cursor.description)
            # Results are produced as they are fetched, so the fetch is under the timer too.
            rows = cursor.fetchmany(cap + 1)
        finally:
            timer.cancel()
            timer.join()
            cursor.close()
        return QueryResult(columns, tuple(rows[:cap]), len(rows) > cap)

    def _failure(self, error: duckdb.Error) -> QueryFailed:
        detail = str(error)
        if isinstance(error, duckdb.InterruptException):
            seconds = self._limits.timeout_seconds
            unit = "second" if seconds == 1 else "seconds"
            return QueryFailed(
                f"the query ran longer than {seconds:g} {unit} and was stopped", detail
            )
        first_line = detail.splitlines()[0]
        if isinstance(error, _SAFE_TO_SHOW) and _QUOTED_SUBQUERY not in first_line:
            return QueryFailed(first_line, detail)
        return QueryFailed(f"the query failed while running ({type(error).__name__})", detail)
