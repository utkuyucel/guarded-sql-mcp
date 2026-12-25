"""Where sqlglot and DuckDB read a text differently, the guard has to side with DuckDB.

Each expression is answered twice: as it is written here, and the way the guard writes it out. The
second test does the same without the corrections. If it fails after an upgrade of sqlglot, the
parser has caught up and the correction can go. If the first one fails, the correction no longer
reaches the parser.
"""

import duckdb
import pytest
from sqlglot.dialects.duckdb import DuckDB

from guarded_sql_mcp import guard
from guarded_sql_mcp.errors import Rejected

TABLE = """
CREATE TABLE t AS
SELECT 3 AS n, TIMESTAMP '2026-01-31 10:00:00' AS ts, '{"a": {"b": 1}}'::JSON AS js
"""

READ_DIFFERENTLY = [
    # Units that DuckDB knows inside the text only.
    "ts + INTERVAL '30 min'",
    "ts + INTERVAL '2 hrs'",
    "ts - INTERVAL '3 mon'",
    # The first cast belongs to the text.
    "DATE '2026-01-31'::VARCHAR",
    "TIMESTAMP '2026-01-31 10:20:30'::DATE::VARCHAR",
    "INTEGER '007'::VARCHAR",
    "DECIMAL(5, 2) '1.239'::VARCHAR",
    "TIMESTAMP WITH TIME ZONE '2026-01-31 10:20:30+00'::DATE::VARCHAR",
    # An arrow that is not a lambda.
    "coalesce(js -> 'a', '{}')",
    "json_type(js -> 'a')",
    "max(json_extract(js, '$.a')) OVER ()",
]
READ_ALIKE = [
    "ts + INTERVAL '1 day'",
    "ts + INTERVAL '1 day 2 hours'",
    "ts + INTERVAL '30' MINUTE",
    "ts + INTERVAL 30 MINUTE",
    "ts + INTERVAL (n) DAYS",
    "ts + INTERVAL (n + 1) HOUR",
    "INTERVAL '1' YEAR + INTERVAL '2' MONTH",
    "ts + INTERVAL '-3 days'",
    "ts + INTERVAL '01:30:00'",
    "DATE '2026-01-31'",
    "DATE '2026-01-31' + 1",
    "'2026-01-31'::DATE::VARCHAR",
    "CAST(DATE '2026-01-31' AS VARCHAR)",
    "EXTRACT(year FROM DATE '2026-01-31')",
    "js -> 'a' ->> 'b'",
    "list_transform([1, 2], lambda x: x + n)",
    "list_filter([1, 2, 3], lambda x, i: x > i - 1)",
]


@pytest.fixture(scope="module")
def con():
    with duckdb.connect() as connection:
        connection.execute(TABLE)
        yield connection


def _answer(con, sql):
    try:
        found = con.execute(sql)
    except duckdb.Error as error:
        return type(error).__name__
    return found.description[0][1], found.fetchall()


def _guarded(sql):
    try:
        return guard.render(guard.parse_select(sql))
    except Rejected as refusal:
        return f"refused: {refusal}"


@pytest.mark.parametrize("expression", READ_DIFFERENTLY + READ_ALIKE)
def test_written_out_by_the_guard_it_has_the_same_answer(con, expression):
    sql = f"SELECT {expression} AS x FROM t"
    plain = _answer(con, sql)

    assert not isinstance(plain, str), plain
    assert _answer(con, _guarded(sql)) == plain


@pytest.mark.parametrize("expression", READ_DIFFERENTLY)
def test_with_the_parser_as_it_comes_it_has_not(con, monkeypatch, expression):
    monkeypatch.setattr(guard, "DIALECT", DuckDB())
    sql = f"SELECT {expression} AS x FROM t"

    assert _answer(con, _guarded(sql)) != _answer(con, sql)
