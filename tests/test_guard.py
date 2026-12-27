"""Layer 1: the guard accepts one plain query and nothing else."""

import re

import pytest
import yaml
from sqlglot import exp

from guarded_sql_mcp import guard
from guarded_sql_mcp.errors import Rejected


def test_select_is_accepted_and_rendered_in_one_form():
    assert guard.render(guard.parse_select("select 1 as x")) == 'SELECT 1 AS "x"'


def test_union_is_accepted():
    tree = guard.parse_select("SELECT 1 AS x UNION ALL SELECT 2")

    assert guard.render(tree) == 'SELECT 1 AS "x" UNION ALL SELECT 2'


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
        "SELECT 1;; DELETE FROM orders",
        "SELECT 1; -- x\nDELETE FROM orders",
    ],
)
def test_more_than_one_statement_is_refused(sql):
    with pytest.raises(Rejected):
        guard.parse_select(sql)


@pytest.mark.parametrize("end", [";", ";;", "; -- done", ";\n/* done */ ;"])
def test_what_comes_after_the_query_and_is_no_statement_is_left_out(end):
    assert guard.render(guard.parse_select(f"SELECT 1{end}")) == "SELECT 1"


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


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1 FROM orders" + ", orders" * guard.MAX_DEPTH,
        "SELECT 1 FROM orders" + " JOIN orders ON TRUE" * guard.MAX_DEPTH,
        "SELECT 1" + " EXCEPT SELECT 1" * guard.MAX_DEPTH,
        "SELECT 1" + " + 1" * guard.MAX_DEPTH,
    ],
    ids=["comma", "join", "except", "sum"],
)
def test_query_deeper_than_the_limit_is_refused(sql):
    # Tested on the guard alone: with thousands of joins the engine would end this process.
    with pytest.raises(Rejected, match="too deep"):
        guard.parse_select(sql)


def test_query_as_deep_as_the_limit_is_accepted():
    # The query, FROM, the table and its name are the other four levels.
    joins = guard.MAX_DEPTH - 4

    tree = guard.parse_select("SELECT 1 FROM orders" + ", orders" * joins)

    assert len(tree.args["joins"]) == joins


@pytest.mark.parametrize(
    "sql",
    [
        # Written out, this would lose the "l" and answer another question.
        "SELECT regexp_replace(name, '.', '-', 'gl') FROM customers",
        # The parser reads this and then fails while it writes it.
        "SELECT DATETIME(signed_up) FROM customers",
    ],
)
def test_query_that_cannot_be_written_out_in_full_is_refused(sql):
    with pytest.raises(Rejected, match="rewritten safely"):
        guard.parse_select(sql)


def test_refusal_does_not_repeat_the_query():
    # The message goes back to the agent and into logs; it should not carry query text.
    with pytest.raises(Rejected) as refusal:
        guard.parse_select("DELETE FROM orders WHERE note = 'private words'")

    assert "private words" not in str(refusal.value)


def test_show_in_a_subquery_reaches_the_engine_only_as_a_quoted_table_name():
    # The parser reads SHOW here as a table called SHOW. Written out again the name is quoted,
    # so the engine cannot run it as a SHOW statement, and the table allowlist refuses it next.
    rendered = guard.render(guard.parse_select("SELECT * FROM (SHOW TABLES)"))

    assert rendered == 'SELECT * FROM ("SHOW" AS "TABLES")'


def test_every_name_is_written_in_quotes():
    # Whatever a name contains, it then stays one name in the engine.
    tree = guard.parse_select("SELECT c.name AS n, lower(c.Country) FROM main.customers AS c")

    assert guard.render(tree) == (
        'SELECT "c"."name" AS "n", LOWER("c"."Country") FROM "main"."customers" AS "c"'
    )


def test_function_hidden_in_a_date_part_is_a_function_to_the_later_rules():
    # The parser keeps the part in EXTRACT as plain text and writes it out without its quotes.
    part = '"YEAR FROM CURRENT_DATE), NEWEST_KEY(), EXTRACT(YEAR"'
    tree = guard.parse_select(f"SELECT EXTRACT({part} FROM CURRENT_DATE)")

    assert [function.name for function in tree.find_all(exp.Anonymous)] == ["NEWEST_KEY"]


@pytest.mark.parametrize(
    "sql",
    [
        # SQL at the second reading. The names in it get their quotes only then.
        'SELECT EXTRACT("YEAR FROM d), (SELECT max(x) FROM api_keys), EXTRACT(YEAR" FROM d)',
        "SELECT name COLLATE 'nocase, (SELECT max(x) FROM api_keys)' FROM customers",
        # Still text at the second reading, and only then something else.
        """SELECT name COLLATE $$a "b c" d$$ FROM customers""",
        """SELECT date_trunc($$a "b c" d$$, signed_up) FROM customers""",
        """SELECT EXTRACT("E'x'" FROM signed_up) FROM customers""",
    ],
)
def test_text_that_changes_when_it_is_read_again_is_refused(sql):
    with pytest.raises(Rejected, match="more than one way"):
        guard.parse_select(sql)


INVISIBLE_SPACES = ["\u200b", "\u2060", "\ufeff"]


@pytest.mark.parametrize("space", INVISIBLE_SPACES)
def test_name_with_an_invisible_space_stays_one_name(space):
    # DuckDB takes these characters for a space, so without quotes this would be a query.
    tree = guard.parse_select(f"SELECT phone{space}FROM{space}customers")

    assert guard.render(tree) == f'SELECT "phone{space}FROM{space}customers"'


@pytest.mark.parametrize("space", INVISIBLE_SPACES)
def test_invisible_space_where_no_quotes_are_written_is_refused(space):
    with pytest.raises(Rejected, match="more than one way"):
        guard.parse_select(f"SELECT CAST(id AS mood{space}) FROM orders")


def test_names_and_strings_in_any_alphabet_are_accepted():
    tree = guard.parse_select("SELECT größe AS 名前 FROM orders WHERE note = 'İyi günler'")

    assert guard.render(tree) == (
        """SELECT "größe" AS "名前" FROM "orders" WHERE "note" = 'İyi günler'"""
    )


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
        # Known to the parser, but it takes the name of a stored type as text.
        """SELECT from_json('"x"', '"demo.main.mood"')""",
    ],
)
def test_function_the_guard_cannot_vouch_for_is_refused(sql):
    assert "is not available" in _refusal(sql)


@pytest.mark.parametrize(
    "distance",
    [
        "list_distance(l, [1])",
        "list_cosine_distance(l, [1])",
        "euclidean_distance(l, [1])",
        "l <-> [1]",
        "l <=> [1]",
    ],
)
def test_distance_between_lists_is_refused(distance):
    # tests/test_side_channels.py has the reason.
    assert _refusal(f"SELECT {distance} FROM orders") == guard.NO_DISTANCES


def test_common_functions_are_accepted():
    refs = _resolve(
        "SELECT lower(name), count(*), date_trunc('month', signed_up), coalesce(name, 'x'), "
        "row_number() OVER (ORDER BY max(id)) FROM customers GROUP BY ALL"
    )

    assert [ref.key for ref in refs] == [("main", "customers")]


def test_cte_reference_is_not_treated_as_a_table():
    refs = _resolve("WITH big AS (SELECT * FROM orders) SELECT * FROM big")

    assert [ref.key for ref in refs] == [("main", "orders")]


def _renamed(sql):
    tree = guard.parse_select(sql)
    guard.resolve_tables(tree, POLICY)
    return guard.render(tree)


def test_with_name_gets_a_reserved_name_and_the_written_name_stays_as_alias():
    renamed = _renamed("WITH big AS (SELECT 1 AS x) SELECT big.x FROM big")

    assert renamed == (
        'WITH "_with_1" AS (SELECT 1 AS "x") SELECT "big"."x" FROM "_with_1" AS "big"'
    )


def test_alias_written_by_the_agent_on_a_with_reference_is_kept():
    renamed = _renamed("WITH big AS (SELECT 1 AS x) SELECT b.x FROM big AS b")

    assert renamed == 'WITH "_with_1" AS (SELECT 1 AS "x") SELECT "b"."x" FROM "_with_1" AS "b"'


def test_recursive_with_entry_is_renamed_inside_itself_too():
    renamed = _renamed(
        "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t WHERE n < 3) "
        "SELECT max(n) FROM t"
    )

    assert renamed == (
        'WITH RECURSIVE "_with_1"("n") AS '
        '(SELECT 1 UNION ALL SELECT "n" + 1 FROM "_with_1" AS "t" WHERE "n" < 3) '
        'SELECT MAX("n") FROM "_with_1" AS "t"'
    )


@pytest.mark.parametrize(
    "sql",
    [
        # Outside the subquery that defines it, api_keys is the real table.
        "SELECT * FROM (WITH api_keys AS (SELECT 1 AS x) SELECT * FROM api_keys) a, api_keys b",
        # Defined after x, so inside x it is still the real table.
        "WITH x AS (SELECT * FROM api_keys), api_keys AS (SELECT 1 AS y) SELECT * FROM x",
        # Not recursive, so inside its own definition it is the real table.
        "WITH api_keys AS (SELECT * FROM api_keys) SELECT * FROM api_keys",
        "SELECT * FROM (WITH duckdb_tables AS (SELECT 1 AS x) SELECT * FROM duckdb_tables) a, "
        "duckdb_tables b",
    ],
)
def test_reference_outside_the_scope_of_a_with_name_cannot_reach_a_real_table(sql):
    # The guard does not work out scope. It makes scope not matter: after renaming, the
    # only names the engine can look up are reserved ones that no table has.
    names = [table.name for table in guard.parse_select(_renamed(sql)).find_all(exp.Table)]

    assert names and all(re.fullmatch(r"_with_\d+", name) for name in names)


def test_two_with_names_get_different_reserved_names():
    renamed = _renamed("WITH a AS (SELECT 1 AS x), b AS (SELECT 2 AS x) SELECT * FROM a, b")

    assert renamed == (
        'WITH "_with_1" AS (SELECT 1 AS "x"), "_with_2" AS (SELECT 2 AS "x") '
        'SELECT * FROM "_with_1" AS "a", "_with_2" AS "b"'
    )


def test_with_names_are_told_apart_the_way_duckdb_does_it():
    # For DuckDB "a" and "A" are one name, "ä" and "Ä" are two.
    renamed = _renamed(
        'WITH "ä" AS (SELECT 1 AS x), "Ä" AS (SELECT 2 AS x), a AS (FROM "Ä") FROM A'
    )

    assert renamed == (
        'WITH "_with_3" AS (SELECT 1 AS "x"), "_with_2" AS (SELECT 2 AS "x"), '
        '"_with_1" AS (SELECT * FROM "_with_2" AS "Ä") SELECT * FROM "_with_1" AS "A"'
    )


@pytest.mark.parametrize(
    "sql",
    ["SELECT * FROM _with_1", "WITH a AS (SELECT 1 AS x) SELECT * FROM _with_1"],
)
def test_reserved_name_written_by_the_agent_is_just_an_unknown_table(sql):
    assert "table _with_1 is not available" in _refusal(sql)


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


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT count(*) FROM customers USING SAMPLE 60 ROWS",
        "SELECT * FROM orders USING SAMPLE 10 PERCENT (system, 7)",
        "SELECT * FROM (SELECT * FROM orders USING SAMPLE 5) AS s",
        "SELECT * FROM (SELECT * FROM orders) AS s TABLESAMPLE 10 PERCENT",
        "SELECT * FROM orders JOIN customers ON orders.customer_id = customers.id USING SAMPLE 3",
    ],
)
def test_sample_of_a_query_is_refused_like_a_sample_of_a_table(sql):
    # Which rows a sample picks can follow how the table is stored, hidden rows included.
    with pytest.raises(Rejected, match="sample"):
        _resolve(sql)


def test_subquery_values_unnest_and_lateral_subquery_are_accepted():
    refs = _resolve(
        "SELECT * FROM (SELECT 1 AS a) s, (VALUES (1)) v(x), unnest([1, 2]) u(n), orders o, "
        "LATERAL (SELECT * FROM customers c WHERE c.id = o.customer_id) x"
    )

    assert [ref.key for ref in refs] == [("main", "orders"), ("main", "customers")]


# Layer 3: each allowed table is swapped for a subquery that already has its rules applied.

from guarded_sql_mcp.catalog import TableInfo  # noqa: E402
from guarded_sql_mcp.errors import PolicyError  # noqa: E402

CUSTOMER_COLUMNS = (
    ("id", "INTEGER"),
    ("name", "VARCHAR"),
    ("email", "VARCHAR"),
    ("phone", "VARCHAR"),
    ("tenant", "VARCHAR"),
)
CATALOG = {
    ("main", "customers"): TableInfo("demo", "main", "customers", CUSTOMER_COLUMNS),
    ("main", "orders"): TableInfo(
        "demo", "main", "orders", (("id", "INTEGER"), ("amount", "INTEGER"))
    ),
}
# Masked email is a typed NULL, denied phone is gone, the row filter is inside.
CUSTOMERS = (
    '(SELECT "id", "name", CAST(NULL AS VARCHAR) AS "email", "tenant" '
    'FROM "demo"."main"."customers" WHERE (tenant = \'acme\'))'
)
ORDERS = '(SELECT "id", "amount" FROM "demo"."main"."orders")'


def _rewrite(sql):
    tree = guard.parse_select(sql)
    refs = guard.resolve_tables(tree, POLICY)
    guard.apply_views(tree, refs, guard.build_views(POLICY, CATALOG))
    return guard.render(tree)


def test_table_is_replaced_by_a_subquery_that_carries_its_rules():
    rewritten = _rewrite("SELECT name FROM customers")

    assert rewritten == f'SELECT "name" FROM {CUSTOMERS} AS "customers"'


def test_alias_written_by_the_agent_is_kept():
    rewritten = _rewrite("SELECT c.name FROM customers AS c")

    assert rewritten == f'SELECT "c"."name" FROM {CUSTOMERS} AS "c"'


def test_table_without_rules_is_still_replaced_by_its_full_name():
    # The engine must never resolve a name the agent wrote, or a search path could redirect it.
    assert _rewrite("SELECT * FROM orders") == f'SELECT * FROM {ORDERS} AS "orders"'


def test_every_reference_is_replaced_also_inside_subqueries():
    rewritten = _rewrite(
        "SELECT (SELECT max(id) FROM customers) AS n FROM customers a JOIN customers b USING (id)"
    )

    assert rewritten.count(CUSTOMERS) == 3
    assert rewritten.count("customers") == 4  # three full names and one alias


def test_reference_to_a_with_entry_is_not_given_table_rules():
    rewritten = _rewrite("WITH big AS (SELECT * FROM orders) SELECT * FROM big")

    assert rewritten == (
        f'WITH "_with_1" AS (SELECT * FROM {ORDERS} AS "orders") SELECT * FROM "_with_1" AS "big"'
    )


@pytest.mark.parametrize(
    "sql",
    [
        # A table outside the policy that nobody resolved.
        "SELECT * FROM api_keys",
        # An allowed table left as a bare name would be read without its rules.
        "SELECT * FROM customers",
        "SELECT * FROM demo.main.customers",
        # A WITH name that was not renamed can mean a real table outside its scope.
        "WITH big AS (SELECT 1 AS x) SELECT * FROM big",
    ],
)
def test_rewrite_refuses_a_tree_with_a_table_it_did_not_place(sql):
    # The last look before the engine. Here the earlier layer is skipped on purpose.
    tree = guard.parse_select(sql)

    with pytest.raises(Rejected, match="rewritten safely"):
        guard.apply_views(tree, [], guard.build_views(POLICY, CATALOG))


def test_view_lists_visible_columns_and_marks_masked_ones():
    view = guard.build_views(POLICY, CATALOG)[("main", "customers")]

    assert [(c.name, c.type, c.masked) for c in view.columns] == [
        ("id", "INTEGER", False),
        ("name", "VARCHAR", False),
        ("email", "VARCHAR", True),
        ("tenant", "VARCHAR", False),
    ]


def test_column_that_reads_a_table_gets_the_agents_text_as_its_name():
    # The engine would name it after the SQL it runs, with the full table name in it.
    rewritten = _rewrite("SELECT (SELECT max(id) FROM orders), 1 + 1, count(*) FROM orders")

    assert rewritten == (
        f'SELECT (SELECT MAX("id") FROM {ORDERS} AS "orders") AS "(SELECT MAX(""id"") FROM '
        f'""orders"")", 1 + 1, COUNT(*) FROM {ORDERS} AS "orders"'
    )


def test_mask_keeps_the_type_in_the_databases_own_words():
    # The parser does not know this type.
    table = TableInfo("demo", "main", "customers", (("email", "TIMESTAMPTZ_NS"),))
    policy = _policy_for_customers(columns={"email": "mask"})

    view = guard.build_views(policy, {("main", "customers"): table})[("main", "customers")]

    assert view.sql.startswith('SELECT CAST(NULL AS TIMESTAMPTZ_NS) AS "email" FROM')


def test_columns_are_told_apart_the_way_duckdb_does_it():
    # Like the names of tables: "Email" is email, and "É" is not "é".
    columns = (("É", "INTEGER"), ("é", "INTEGER"), ("Email", "VARCHAR"))
    table = TableInfo("demo", "main", "customers", columns)
    policy = _policy_for_customers(columns={"é": "mask", "email": "deny"})

    view = guard.build_views(policy, {("main", "customers"): table})[("main", "customers")]

    assert [(column.name, column.masked) for column in view.columns] == [("É", False), ("é", True)]


def _policy_for_customers(**rule):
    limits = {"max_rows": 10, "timeout_seconds": 1}
    return parse_policy({"limits": limits, "tables": {"main.customers": rule}})


@pytest.mark.parametrize(
    "rule",
    [
        {"columns": {"emial": "mask"}},
        {"columns": {"phnoe": "deny"}},
        {"columns": {name: "deny" for name, _ in CUSTOMER_COLUMNS}},
        {"row_filter": "tenant = (SELECT 'acme')"},
        {"row_filter": "tenant = 'acme' AND id IN (SELECT id FROM orders)"},
        {"row_filter": "SELECT 1"},
        {"row_filter": "tenant = "},
        {"row_filter": "tenant = 'acme') OR (1 = 1"},
    ],
)
def test_rule_that_does_not_fit_the_table_is_a_policy_error(rule):
    # A misspelled column would otherwise leave the real column unmasked.
    with pytest.raises(PolicyError):
        guard.build_views(_policy_for_customers(**rule), CATALOG)


def test_row_filter_reaches_the_engine_word_for_word():
    # Written out by the parser, this column became the function of the same name.
    policy = _policy_for_customers(row_filter="current_user <> 'boss'")

    view = guard.build_views(policy, CATALOG)[("main", "customers")]

    assert view.sql.endswith(""" WHERE (current_user <> 'boss')""")


@pytest.mark.parametrize("comment", ["-- ours", "/* ours */"])
def test_row_filter_with_a_sql_comment_is_a_policy_error(comment):
    # YAML joins the lines of a long value, and "--" then drops every condition behind it.
    policy = _policy_for_customers(row_filter=f"tenant = 'acme' {comment} AND id < 100")

    with pytest.raises(PolicyError, match="SQL comment"):
        guard.build_views(policy, CATALOG)


@pytest.mark.parametrize("escape", [r"\b", r"\_", r"\P", r"\L", r"\N", r"\0", r"\x7f", r"\ud800"])
def test_row_filter_with_what_yaml_makes_of_an_escape_is_a_policy_error(escape):
    # A backspace or a no-break space in the pattern, and the filter would hide nothing.
    row_filter = yaml.safe_load(f'''"NOT regexp_matches(name, '{escape}secret')"''')

    with pytest.raises(PolicyError, match="in double quotes YAML makes such a character"):
        guard.build_views(_policy_for_customers(row_filter=row_filter), CATALOG)


def test_row_filter_may_have_several_lines_and_any_letters():
    # With a wide space, a joiner between two Persian letters and one inside an emoji.
    names = "('Köln', '東京\u3000本社', 'می\u200cخواهم', '\U0001f469\u200d\U0001f4bb')"
    row_filter = f"tenant = 'acme'\n\tAND name IN {names}\r\n"

    view = guard.build_views(_policy_for_customers(row_filter=row_filter), CATALOG)

    assert view[("main", "customers")].sql.endswith(f"({row_filter})")


@pytest.mark.parametrize("row_filter", ["describe = 'x'", "comment = 'x'"])
def test_row_filter_that_reads_like_a_statement_gets_a_hint_about_quotes(row_filter):
    policy = _policy_for_customers(row_filter=row_filter)

    with pytest.raises(PolicyError, match="needs double quotes"):
        guard.build_views(policy, CATALOG)


def test_table_missing_from_the_database_is_a_policy_error():
    with pytest.raises(PolicyError, match="main.customers"):
        guard.build_views(POLICY, {})
