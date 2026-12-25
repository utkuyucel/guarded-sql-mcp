"""What the database itself says about the tables named in the policy.

Functions are called by their full name here. By its short name, a macro stored in the
database would stand in for the built-in one.
"""

from __future__ import annotations

from dataclasses import dataclass

import duckdb

from guarded_sql_mcp.errors import PolicyError
from guarded_sql_mcp.policy import Policy, TableKey, fold

_COLUMNS_SQL = """
SELECT c.table_schema, c.table_name, c.column_name, c.data_type, t.table_type
FROM information_schema.columns AS c
JOIN information_schema.tables AS t USING (table_catalog, table_schema, table_name)
WHERE c.table_catalog = system.main.current_database()
  AND system.main.lower(c.table_schema) = ? AND system.main.lower(c.table_name) = ?
ORDER BY c.ordinal_position
"""


@dataclass(frozen=True)
class TableInfo:
    catalog: str
    schema: str
    name: str
    columns: tuple[tuple[str, str], ...]


def _table_info(catalog: str, rows: list[tuple]) -> TableInfo:
    schema, name, _, _, kind = rows[0]
    if kind != "BASE TABLE":
        # A view can read tables that the policy leaves out, and nothing here looks inside it.
        raise PolicyError(f"{schema}.{name} is a view; the policy can list base tables only")
    columns = tuple((column, type_) for _, _, column, type_, _ in rows)
    return TableInfo(catalog, schema, name, columns)


def read_catalog(con: duckdb.DuckDBPyConnection, policy: Policy) -> dict[TableKey, TableInfo]:
    """Columns of every policy table that exists. A table that does not exist is left out."""
    catalog = con.execute("SELECT system.main.current_database()").fetchone()[0]
    found: dict[TableKey, TableInfo] = {}
    for key in policy.tables:
        rows = con.execute(_COLUMNS_SQL, list(key)).fetchall()
        # lower() changes more than A to Z, so it can find another table with an odd letter as well.
        rows = [row for row in rows if (fold(row[0]), fold(row[1])) == key]
        if rows:
            found[key] = _table_info(catalog, rows)
    return found


def reserved_names(con: duckdb.DuckDBPyConnection, prefix: str) -> list[str]:
    """Tables and views whose name starts with ``prefix``, in any schema, whatever the case."""
    lowered = "system.main.lower(table_name)"
    sql = (
        "SELECT table_name FROM information_schema.tables "
        f"WHERE system.main.starts_with({lowered}, ?) ORDER BY {lowered}"
    )
    return [name for (name,) in con.execute(sql, [prefix.lower()]).fetchall()]


def function_or_type_names(
    con: duckdb.DuckDBPyConnection, kind: str, *, built_in: bool
) -> frozenset[str]:
    """Names of the functions or types that are built in, or of those the database stores."""
    which = "internal" if built_in else "NOT internal"
    sql = f"SELECT {kind}_name FROM system.main.duckdb_{kind}s() WHERE {which}"
    return frozenset(fold(name) for (name,) in con.execute(sql).fetchall())


def stand_ins(con: duckdb.DuckDBPyConnection) -> list[str]:
    """Stored functions and types with the name of a built-in one. DuckDB finds them first."""
    return sorted(
        name
        for kind in ("function", "type")
        for name in function_or_type_names(con, kind, built_in=True)
        & function_or_type_names(con, kind, built_in=False)
    )
