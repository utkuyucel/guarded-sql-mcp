"""Layer 1: the guard accepts one plain query and nothing else."""

import pytest

from guarded_sql_mcp import guard
from guarded_sql_mcp.errors import Rejected


def test_select_is_accepted_and_rendered_in_one_form():
    assert guard.render(guard.parse_select("select 1 as x")) == "SELECT 1 AS x"


def test_union_is_accepted():
    tree = guard.parse_select("SELECT 1 AS x UNION ALL SELECT 2")

    assert guard.render(tree) == "SELECT 1 AS x UNION ALL SELECT 2"


def test_comments_do_not_reach_the_engine():
    assert guard.render(guard.parse_select("SELECT 1 /* a */ -- b")) == "SELECT 1"


@pytest.mark.parametrize(
    "sql",
    [
        "DROP TABLE orders",
        "DELETE FROM orders",
        "UPDATE orders SET amount = 0",
        "INSERT INTO orders SELECT * FROM orders",
        "CREATE TABLE loot AS SELECT 1",
        "CREATE TEMP TABLE loot AS SELECT 1",
        "TRUNCATE orders",
        "ALTER TABLE orders ADD COLUMN note VARCHAR",
        "COPY orders TO 'out.csv'",
        "EXPORT DATABASE 'dump'",
        "ATTACH 'side.duckdb' AS side",
        "INSTALL httpfs",
        "LOAD httpfs",
        "SET threads = 1",
        "SET VARIABLE loot = 1",
        "RESET threads",
        "USE hr",
        "PRAGMA database_list",
        "CALL pragma_table_info('orders')",
        "PREPARE p AS SELECT 1",
        "EXECUTE p",
        "EXPLAIN SELECT 1",
        "DESCRIBE orders",
        "SUMMARIZE orders",
        "SHOW TABLES",
        "PIVOT orders ON status USING sum(amount)",
        "BEGIN",
        "CHECKPOINT",
        "VACUUM",
        "VALUES (1)",
        "(SELECT 1)",
    ],
)
def test_statement_that_is_not_a_select_is_refused(sql):
    with pytest.raises(Rejected):
        guard.parse_select(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1; DROP TABLE orders",
        "SELECT 1; SELECT 2",
        "SELECT ';'; DELETE FROM orders",
        "SELECT 1 -- x\n; DELETE FROM orders",
    ],
)
def test_more_than_one_statement_is_refused(sql):
    with pytest.raises(Rejected):
        guard.parse_select(sql)


@pytest.mark.parametrize(
    "sql",
    [
        # The parser renders SELECT INTO as CREATE TABLE, so it must not get through.
        "SELECT * INTO loot FROM orders",
        "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
        "WITH i AS (INSERT INTO orders SELECT * FROM orders RETURNING *) SELECT * FROM i",
        "SELECT * FROM (DESCRIBE orders)",
        "SELECT * FROM (SUMMARIZE orders)",
        "SELECT * FROM orders PIVOT (sum(amount) FOR status IN ('paid'))",
        "SELECT * FROM orders UNPIVOT (v FOR k IN (amount, id))",
    ],
)
def test_statement_hidden_inside_a_select_is_refused(sql):
    with pytest.raises(Rejected):
        guard.parse_select(sql)


@pytest.mark.parametrize("sql", ["SELECT ?", "SELECT $1", "SELECT $name", "SELECT :name"])
def test_placeholders_are_refused(sql):
    # A placeholder would be filled by whatever the connection has bound, not by the agent.
    with pytest.raises(Rejected):
        guard.parse_select(sql)


@pytest.mark.parametrize("sql", ["", "   ", "SELEC 1", "SELECT (", "SELECT 1 FROM", ";"])
def test_text_that_is_not_sql_is_refused(sql):
    with pytest.raises(Rejected):
        guard.parse_select(sql)


def test_very_deep_nesting_is_refused_instead_of_crashing():
    sql = "SELECT " + "(" * 5000 + "1" + ")" * 5000

    with pytest.raises(Rejected):
        guard.render(guard.parse_select(sql))


def test_refusal_does_not_repeat_the_query():
    # The message goes back to the agent and into logs; it should not carry query text.
    with pytest.raises(Rejected) as refusal:
        guard.parse_select("DELETE FROM orders WHERE note = 'private words'")

    assert "private words" not in str(refusal.value)


def test_show_in_a_subquery_reaches_the_engine_only_as_a_quoted_table_name():
    # The parser reads SHOW here as a table called SHOW. Written out again the name is quoted,
    # so the engine cannot run it as a SHOW statement, and the table allowlist refuses it next.
    rendered = guard.render(guard.parse_select("SELECT * FROM (SHOW TABLES)"))

    assert rendered == 'SELECT * FROM ("SHOW" AS TABLES)'
