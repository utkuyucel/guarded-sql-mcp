"""Layer 4: the database connection, locked down, with its own checks before it runs anything.

DuckDB's manual says these settings are defense in depth and not a substitute for a sandbox.
The engine is the last layer here, not the only one.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path

import duckdb

from guarded_sql_mcp.catalog import TableInfo, read_catalog, reserved_names
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.guard import ONLY_SELECT
from guarded_sql_mcp.policy import Limits, Policy, TableKey

MEMORY_LIMIT = "512MB"
NOT_APPROVED = "the query reads a table that was not approved"

# The lock goes last. After it no setting can be changed back until the process restarts.
_LOCKDOWN = (
    "SET autoload_known_extensions = false",
    "SET autoinstall_known_extensions = false",
    "SET allow_community_extensions = false",
    f"SET memory_limit = '{MEMORY_LIMIT}'",
    "SET enable_external_access = false",
    "SET disabled_filesystems = 'LocalFileSystem'",
    "SET lock_configuration = true",
)
# Raised before any row is read, and their first line names only what the query itself wrote.
# Every other engine error can quote a value from the data, so only its type is passed on.
_SAFE_TO_SHOW = (duckdb.BinderException, duckdb.ParserException)


@dataclass(frozen=True)
class QueryResult:
    columns: tuple[str, ...]
    rows: tuple[tuple, ...]
    truncated: bool


class Engine:
    def __init__(self, path: Path, limits: Limits) -> None:
        self._limits = limits
        self._lock = threading.Lock()
        self._con = duckdb.connect(str(path), read_only=True)
        for setting in _LOCKDOWN:
            self._con.execute(setting)

    def close(self) -> None:
        self._con.close()

    def read_catalog(self, policy: Policy) -> dict[TableKey, TableInfo]:
        with self._lock:
            return read_catalog(self._con, policy)

    def reserved_names(self, prefix: str) -> list[str]:
        with self._lock:
            return reserved_names(self._con, prefix)

    def run(self, sql: str, approved: frozenset[str]) -> QueryResult:
        """Run one SELECT that reads only the ``approved`` tables, within the limits."""
        with self._lock:
            try:
                self._check(sql, approved)
                return self._fetch(sql)
            except duckdb.Error as error:
                raise self._failure(error) from error

    def _check(self, sql: str, approved: frozenset[str]) -> None:
        """Refuse on the engine's own reading of the text, whatever the guard made of it.

        The table check sees user tables only. The system catalog is invisible to it.
        """
        kinds = [statement.type for statement in self._con.extract_statements(sql)]
        if kinds != [duckdb.StatementType.SELECT]:
            raise Rejected(ONLY_SELECT)
        if not self._con.get_table_names(sql, qualified=True) <= approved:
            raise Rejected(NOT_APPROVED)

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
            seconds = self._limits.timeout_seconds
            unit = "second" if seconds == 1 else "seconds"
            return QueryFailed(
                f"the query ran longer than {seconds:g} {unit} and was stopped", detail
            )
        if isinstance(error, _SAFE_TO_SHOW):
            return QueryFailed(detail.splitlines()[0], detail)
        return QueryFailed(f"the query failed while running ({type(error).__name__})", detail)
