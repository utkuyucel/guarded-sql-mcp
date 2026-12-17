"""What the database itself says about the tables named in the policy."""

from __future__ import annotations

from dataclasses import dataclass

import duckdb

from guarded_sql_mcp.errors import PolicyError
from guarded_sql_mcp.policy import Policy, TableKey

_COLUMNS_SQL = """
SELECT c.table_schema, c.table_name, c.column_name, c.data_type, t.table_type
FROM information_schema.columns AS c
JOIN information_schema.tables AS t USING (table_catalog, table_schema, table_name)
WHERE c.table_catalog = current_database()
  AND lower(c.table_schema) = ? AND lower(c.table_name) = ?
ORDER BY c.ordinal_position
"""


@dataclass(frozen=True)
class TableInfo:
    catalog: str
    schema: str
    name: str
    # How the engine writes this table when asked which tables a query reads.
    engine_name: str
    columns: tuple[tuple[str, str], ...]


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _engine_name(con: duckdb.DuckDBPyConnection, parts: tuple[str, str, str]) -> str:
    (name,) = con.get_table_names("SELECT * FROM " + ".".join(map(_quoted, parts)), qualified=True)
    return name


def _table_info(catalog: str, rows: list[tuple], con: duckdb.DuckDBPyConnection) -> TableInfo:
    schema, name, _, _, kind = rows[0]
    if kind != "BASE TABLE":
        # The engine reports a view as the tables under it, so its own check of what a query
        # reads could not tell the view from those tables.
        raise PolicyError(f"{schema}.{name} is a view; the policy can list base tables only")
    engine_name = _engine_name(con, (catalog, schema, name))
    columns = tuple((column, type_) for _, _, column, type_, _ in rows)
    return TableInfo(catalog, schema, name, engine_name, columns)


def read_catalog(con: duckdb.DuckDBPyConnection, policy: Policy) -> dict[TableKey, TableInfo]:
    """Columns of every policy table that exists. A table that does not exist is left out."""
    catalog = con.execute("SELECT current_database()").fetchone()[0]
    found: dict[TableKey, TableInfo] = {}
    for key in policy.tables:
        rows = con.execute(_COLUMNS_SQL, list(key)).fetchall()
        if rows:
            found[key] = _table_info(catalog, rows, con)
    return found


def reserved_names(con: duckdb.DuckDBPyConnection, prefix: str) -> list[str]:
    """Tables and views whose name starts with ``prefix``, in any schema, whatever the case."""
    sql = (
        "SELECT table_name FROM information_schema.tables "
        "WHERE starts_with(lower(table_name), ?) ORDER BY lower(table_name)"
    )
    return [name for (name,) in con.execute(sql, [prefix.lower()]).fetchall()]
