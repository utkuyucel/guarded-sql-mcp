"""Quoted text stays text, wherever the agent puts it.

The attacks in ``cases.py`` hide SQL in the places that once let it out. This test does not
need to know the places: it puts the hidden SQL where every single word of ordinary queries
was, and asks DuckDB's own parser what the guard made of it.
"""

import duckdb
import pytest
from sqlglot.dialects.duckdb import DuckDB

from guarded_sql_mcp import guard
from guarded_sql_mcp.errors import Rejected
from guarded_sql_mcp.policy import parse_policy

POLICY = parse_policy(
    {
        "limits": {"max_rows": 100, "timeout_seconds": 1},
        "tables": {"main.customers": {}, "main.orders": {}},
    }
)
QUERIES = (
    "SELECT c.name AS n, count(*) FROM main.customers AS c GROUP BY c.name HAVING count(*) > 1",
    "SELECT EXTRACT(year FROM signed_up), date_trunc('month', signed_up) FROM customers",
    "SELECT date_diff('day', signed_up, DATE '2026-01-01'), INTERVAL 1 day FROM customers",
    "SELECT CAST(id AS integer), id::text, TRY_CAST(name AS date) FROM customers",
    "SELECT CAST(NULL AS STRUCT(a integer, b text)), {'k': 1}.k, MAP {'k': 1} FROM orders",
    "SELECT name COLLATE nocase FROM customers ORDER BY name COLLATE de NULLS LAST",
    "SELECT sum(amount) OVER w FROM orders WINDOW w AS (PARTITION BY status ORDER BY id)",
    "SELECT rank() OVER (ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM orders",
    "SELECT * EXCLUDE (id) REPLACE (upper(name) AS name) FROM customers AS c(id, name)",
    "SELECT * FROM orders AS o JOIN customers AS c USING (id) WHERE o.status LIKE 'p%' ESCAPE 'x'",
    "WITH big(a) AS (SELECT id FROM orders) SELECT big.a FROM big UNION ALL SELECT 2 AS a",
    "SELECT list_transform([1, 2], x -> x + 1), list_filter([1], lambda y: y > 0) FROM orders",
    "SELECT '{}'::json -> 'a' ->> 'b', signed_up AT TIME ZONE 'UTC' FROM customers",
    "SELECT string_agg(name, ', ' ORDER BY id) FILTER (WHERE id > 1) FROM customers",
    "SELECT trim(BOTH 'x' FROM name), substring(name FROM 1 FOR 2) FROM customers LIMIT 5",
    "SELECT u.n, v.x FROM unnest([1]) AS u(n), (VALUES (1)) AS v(x)",
    "SELECT INTERVAL '3' day, INTERVAL '2 hours' AS i, INTERVAL (id) month FROM orders",
    "SELECT TIMESTAMP '2026-01-01'::date, decimal(5, 2) '1.5', coalesce('{}' -> 'a', 'b')",
)
HIDDEN = (
    "x), (SELECT 1 FROM planted), (x",
    "x, (SELECT 1 FROM planted) AS x, x",
    "x UNION ALL SELECT 1 FROM planted --",
    "YEAR FROM id), (SELECT 1 FROM planted), EXTRACT(YEAR",
)
QUOTES = ('"{}"', "'{}'", "$${}$$", "E'{}'")


def _with_hidden_text() -> list[str]:
    found = []
    for query in QUERIES:
        for word in DuckDB.Tokenizer().tokenize(query):
            if not any(character.isalpha() for character in word.text):
                continue
            before, after = query[: word.start], query[word.end + 1 :]
            found += [before + q.format(text) + after for q in QUOTES for text in HIDDEN]
    return found


def _became_sql(con: duckdb.DuckDBPyConnection, sql: str) -> bool:
    try:
        tree = guard.parse_select(sql)
        guard.resolve_tables(tree, POLICY)
    except Rejected:
        return False
    (seen,) = con.execute("SELECT json_serialize_sql(?)", [guard.render(tree)]).fetchone()
    return '"table_name":"planted"' in seen


@pytest.fixture(scope="module")
def con():
    with duckdb.connect() as connection:
        yield connection


def test_hidden_text_never_becomes_sql(con):
    assert [sql for sql in _with_hidden_text() if _became_sql(con, sql)] == []


def test_without_quotes_and_a_second_reading_it_does_in_many_places(con, monkeypatch):
    # The same queries against the guard as it once was, to show that the test above can fail.
    monkeypatch.setattr(guard, "_read_back", lambda tree: tree)
    unquoted = {"dialect": guard.DIALECT, "comments": False}
    monkeypatch.setattr(guard, "render", lambda tree: tree.sql(**unquoted))

    assert len([sql for sql in _with_hidden_text() if _became_sql(con, sql)]) > 20
