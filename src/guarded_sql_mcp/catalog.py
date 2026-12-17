"""What the database itself says about the tables named in the policy."""

from __future__ import annotations

from dataclasses import dataclass

import duckdb

from guarded_sql_mcp.policy import Policy, TableKey

_COLUMNS_SQL = """
SELECT table_schema, table_name, column_name, data_type
FROM information_schema.columns
WHERE table_catalog = current_database() AND lower(table_schema) = ? AND lower(table_name) = ?
ORDER BY ordinal_position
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


def read_catalog(con: duckdb.DuckDBPyConnection, policy: Policy) -> dict[TableKey, TableInfo]:
    """Columns of every policy table that exists. A table that does not exist is left out."""
    catalog = con.execute("SELECT current_database()").fetchone()[0]
    found: dict[TableKey, TableInfo] = {}
    for key in policy.tables:
        rows = con.execute(_COLUMNS_SQL, list(key)).fetchall()
        if rows:
            schema, name = rows[0][:2]
            engine_name = _engine_name(con, (catalog, schema, name))
            columns = tuple((column, type_) for _, _, column, type_ in rows)
            found[key] = TableInfo(catalog, schema, name, engine_name, columns)
    return found
