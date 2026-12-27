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

from guarded_sql_mcp.catalog import (
    TableInfo,
    function_or_type_names,
    read_catalog,
    reserved_names,
    stand_ins,
)
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.guard import (
    NOT_AVAILABLE,
    ONLY_SELECT,
    TOO_DEEP,
    TableView,
    is_reserved_name,
)
from guarded_sql_mcp.policy import Limits, Policy, TableKey, fold

MEMORY_LIMIT = "512MB"
NOT_APPROVED = "the query reads a table that was not approved"
NEEDS_A_NAME = "give every column that holds a subquery a name with AS"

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
# What a query can be made of. A write inside WITH has a node of its own.
_READS = ("SELECT_NODE", "SET_OPERATION_NODE", "RECURSIVE_CTE_NODE")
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


def ran_too_long(limits: Limits, detail: str) -> QueryFailed:
    seconds = limits.timeout_seconds
    unit = "second" if seconds == 1 else "seconds"
    return QueryFailed(f"the query ran longer than {seconds:g} {unit} and was stopped", detail)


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


def _is_named_after_its_sql(column: dict) -> bool:
    """True if DuckDB would show the SQL of a subquery, and the policy in it, as a column name."""
    has_a_name = column["alias"] or column["class"] in ("COLUMN_REF", "STAR")
    return not has_a_name and any(n.get("type") == "BASE_TABLE" for n in _outside(column, []))


class Engine:
    def __init__(self, path: Path, limits: Limits) -> None:
        self._limits = limits
        self._lock = threading.Lock()
        self._con = duckdb.connect(str(path), read_only=True)
        for setting in _LOCKDOWN:
            self._con.execute(setting)
        self._stored_functions = function_or_type_names(self._con, "function", built_in=False)
        self._built_in_types = function_or_type_names(self._con, "type", built_in=True)

    def close(self) -> None:
        self._con.close()

    def read_catalog(self, policy: Policy) -> dict[TableKey, TableInfo]:
        with self._lock:
            return read_catalog(self._con, policy)

    def reserved_names(self, prefix: str) -> list[str]:
        with self._lock:
            return reserved_names(self._con, prefix)

    def stand_ins(self) -> list[str]:
        with self._lock:
            return stand_ins(self._con)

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
        no_names_seen: set[int] = set()
        for node in _outside(self._syntax_tree(sql), placed):
            kind = node.get("type")
            if isinstance(kind, str) and kind.endswith("_NODE") and kind not in _READS:
                raise Rejected(ONLY_SELECT)
            # A macro can read any table. The guard lets the names pass that it knows from other
            # databases, such as safe_add.
            name = node.get("function_name")
            if name in self._stored_functions:
                raise Rejected(NOT_AVAILABLE.format(kind="function", name=name))
            # Types can be stored as well, and an ENUM is a list of values.
            type_ = node.get("type_name")
            if type_ and not self._is_built_in_type(node):
                raise Rejected(NOT_AVAILABLE.format(kind="type", name=type_))
            if kind in _SOURCES and not _is_harmless(node):
                raise Rejected(NOT_APPROVED)
            if node.get("class") == "SUBQUERY":
                # It is part of an expression, so nobody gets to see the names of its columns.
                no_names_seen.add(id(node["subquery"]["node"]))
            # The guard names these already, all but a subquery in a WINDOW clause.
            by_sql = map(_is_named_after_its_sql, node.get("select_list", ()))
            if id(node) not in no_names_seen and any(by_sql):
                raise Rejected(NEEDS_A_NAME)

    def _is_built_in_type(self, node: dict) -> bool:
        has_a_schema = node.get("schema") or node.get("catalog")
        return not has_a_schema and fold(node["type_name"]) in self._built_in_types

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
            return ran_too_long(self._limits, detail)
        first_line = detail.splitlines()[0]
        if isinstance(error, _SAFE_TO_SHOW) and _QUOTED_SUBQUERY not in first_line:
            return QueryFailed(first_line, detail)
        return QueryFailed(f"the query failed while running ({type(error).__name__})", detail)
