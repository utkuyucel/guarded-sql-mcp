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


# Layer 2: every table must be in the policy, and nothing else may supply rows or run code.

from guarded_sql_mcp.policy import parse_policy  # noqa: E402

POLICY = parse_policy(
    {
        "limits": {"max_rows": 100, "timeout_seconds": 1},
        "tables": {
            "main.customers": {
                "row_filter": "tenant = 'acme'",
                "columns": {"email": "mask", "phone": "deny"},
            },
            "main.orders": {},
        },
    }
)


def _resolve(sql):
    return guard.resolve_tables(guard.parse_select(sql), POLICY)


def _refusal(sql):
    with pytest.raises(Rejected) as refusal:
        _resolve(sql)
    return str(refusal.value)


def test_allowed_tables_are_found_with_their_policy_keys():
    refs = _resolve("SELECT * FROM customers c JOIN main.orders o ON o.customer_id = c.id")

    assert [ref.key for ref in refs] == [("main", "customers"), ("main", "orders")]


def test_table_names_match_without_regard_to_case_or_quotes():
    assert [ref.key for ref in _resolve('SELECT * FROM "MAIN"."Customers"')] == [
        ("main", "customers")
    ]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM api_keys",
        'SELECT * FROM "api_keys"',
        "SELECT * FROM API_KEYS",
        "SELECT * FROM main.api_keys",
        "SELECT * FROM hr.salaries",
        "SELECT * FROM hr.customers",
        "SELECT * FROM customer_contacts",
        "SELECT * FROM information_schema.tables",
        "SELECT * FROM duckdb_tables",
        "SELECT * FROM sqlite_master",
        "SELECT * FROM '/tmp/notes.csv'",
        "SELECT (SELECT max(secret) FROM api_keys)",
        "SELECT 1 FROM orders WHERE EXISTS (SELECT 1 FROM api_keys)",
        "SELECT * FROM orders o JOIN api_keys k ON true",
        "SELECT name FROM customers UNION ALL SELECT secret FROM api_keys",
        "WITH k AS (SELECT * FROM api_keys) SELECT * FROM k",
        "SELECT * FROM orders o, LATERAL (SELECT secret FROM api_keys) k",
    ],
)
def test_table_outside_the_policy_is_refused(sql):
    assert "is not available" in _refusal(sql)


@pytest.mark.parametrize(
    "sql", ["SELECT * FROM demo.main.customers", "SELECT * FROM demo.main.api_keys"]
)
def test_catalog_qualified_name_is_refused(sql):
    # A three-part name could point into another attached database.
    assert "is not available" in _refusal(sql)


def test_refusal_reads_the_same_for_a_hidden_table_and_a_missing_one():
    # A different message would tell the agent which hidden names exist.
    hidden = _refusal("SELECT * FROM api_keys").replace("api_keys", "X")
    missing = _refusal("SELECT * FROM no_such_table").replace("no_such_table", "X")

    assert hidden == missing


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM read_csv('/tmp/notes.csv')",
        "SELECT * FROM read_text('/tmp/notes.csv')",
        "SELECT * FROM glob('/tmp/*')",
        "SELECT * FROM query('SELECT * FROM api_keys')",
        "SELECT * FROM query_table('api_keys')",
        "SELECT * FROM duckdb_tables()",
        "SELECT * FROM range(10)",
        "SELECT * FROM generate_series(1, 3)",
        "SELECT * FROM orders, LATERAL query_table('api_keys')",
        "SELECT * FROM orders, LATERAL read_csv('/tmp/notes.csv')",
        "SELECT * FROM orders CROSS JOIN query_table('api_keys') q",
    ],
)
def test_table_function_is_refused(sql):
    with pytest.raises(Rejected):
        _resolve(sql)


@pytest.mark.parametrize(
    "sql",
    [
        # stats() reads column statistics that still cover rows a filter removes.
        "SELECT stats(name) FROM customers",
        "SELECT name.stats() FROM customers",
        "SELECT current_setting('secret_directory')",
        "SELECT ('secret_directory').current_setting()",
        "SELECT getvariable('loot')",
        "SELECT newest_key()",
        "SELECT error(name) FROM customers",
        "SELECT sleep_ms(60000)",
        "SELECT lower(newest_key())",
    ],
)
def test_function_the_parser_does_not_know_is_refused(sql):
    assert "is not available" in _refusal(sql)


def test_common_functions_are_accepted():
    refs = _resolve(
        "SELECT lower(name), count(*), date_trunc('month', signed_up), coalesce(name, 'x'), "
        "row_number() OVER (ORDER BY max(id)) FROM customers GROUP BY ALL"
    )

    assert [ref.key for ref in refs] == [("main", "customers")]


def test_cte_reference_is_not_treated_as_a_table():
    refs = _resolve("WITH big AS (SELECT * FROM orders) SELECT * FROM big")

    assert [ref.key for ref in refs] == [("main", "orders")]


def test_cte_named_like_an_allowed_table_is_refused():
    # Inside its own definition such a name means the real table, which the rewrite would miss.
    assert "WITH name" in _refusal("WITH customers AS (SELECT 1 AS x) SELECT * FROM customers")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM customers TABLESAMPLE 10 PERCENT",
        "SELECT * FROM customers AT (VERSION => 1)",
        "SELECT * FROM (orders o JOIN customers c ON true)",
        "SELECT * FROM (SHOW TABLES)",
    ],
)
def test_table_clause_the_rewrite_cannot_carry_is_refused(sql):
    with pytest.raises(Rejected):
        _resolve(sql)


def test_subquery_values_unnest_and_lateral_subquery_are_accepted():
    refs = _resolve(
        "SELECT * FROM (SELECT 1 AS a) s, (VALUES (1)) v(x), unnest([1, 2]) u(n), orders o, "
        "LATERAL (SELECT * FROM customers c WHERE c.id = o.customer_id) x"
    )

    assert [ref.key for ref in refs] == [("main", "orders"), ("main", "customers")]
