"""What the guard knows about table columns comes from the database, not from the agent."""

import duckdb
import pytest

from guarded_sql_mcp.catalog import (
    TableInfo,
    function_or_type_names,
    read_catalog,
    reserved_names,
    stand_ins,
)
from guarded_sql_mcp.demo import build_demo
from guarded_sql_mcp.errors import PolicyError
from guarded_sql_mcp.policy import parse_policy

LIMITS = {"max_rows": 10, "timeout_seconds": 1}


@pytest.fixture
def con(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    connection = duckdb.connect(str(path), read_only=True)
    yield connection
    connection.close()


def test_columns_come_back_in_table_order_with_their_types(con):
    policy = parse_policy({"limits": LIMITS, "tables": {"main.orders": {}}})

    assert read_catalog(con, policy) == {
        ("main", "orders"): TableInfo(
            catalog="demo",
            schema="main",
            name="orders",
            columns=(
                ("id", "INTEGER"),
                ("customer_id", "INTEGER"),
                ("amount", "INTEGER"),
                ("status", "VARCHAR"),
                ("ordered_on", "DATE"),
            ),
        )
    }


def test_table_in_another_schema_is_found_by_its_schema(con):
    policy = parse_policy({"limits": LIMITS, "tables": {"HR.Salaries": {}}})

    info = read_catalog(con, policy)[("hr", "salaries")]

    assert (info.catalog, info.schema, info.name) == ("demo", "hr", "salaries")


def test_table_that_does_not_exist_is_left_out(con):
    # The caller turns the gap into a policy error; guessing columns here would hide it.
    policy = parse_policy({"limits": LIMITS, "tables": {"main.no_such_table": {}}})

    assert read_catalog(con, policy) == {}


def test_same_name_in_the_temp_catalog_is_not_mistaken_for_the_table(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    policy = parse_policy({"limits": LIMITS, "tables": {"main.orders": {}}})
    with duckdb.connect(str(path)) as connection:
        connection.execute("CREATE TEMP TABLE orders (stolen VARCHAR)")

        columns = read_catalog(connection, policy)[("main", "orders")].columns

    assert columns[0] == ("id", "INTEGER")


def test_view_in_the_policy_is_refused(con):
    # A view can read tables that the policy leaves out, and nothing here looks inside it.
    policy = parse_policy({"limits": LIMITS, "tables": {"main.customer_contacts": {}}})

    with pytest.raises(PolicyError, match="main.customer_contacts is a view"):
        read_catalog(con, policy)


def test_demo_database_has_no_object_with_a_reserved_name(con):
    assert reserved_names(con, "_with_") == []


def test_table_or_view_with_a_reserved_name_is_found_whatever_its_case(tmp_path):
    # A reference outside the scope of a renamed WITH entry would reach such an object.
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    with duckdb.connect(str(path)) as connection:
        connection.execute('CREATE VIEW "_WITH_2" AS SELECT 1 AS x')
        connection.execute("CREATE TABLE hr._with_10 (x INTEGER)")
        connection.execute("CREATE TABLE with_3 (x INTEGER)")

        # Ordered as text without regard to case, so 10 sorts before 2.
        assert reserved_names(connection, "_with_") == ["_with_10", "_WITH_2"]


def test_names_of_stored_functions_and_types_come_back_in_small_letters(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    with duckdb.connect(str(path)) as connection:
        connection.execute('CREATE MACRO "Sum"(x) AS x')
        connection.execute("CREATE MACRO hr.pay() AS TABLE SELECT * FROM hr.salaries")
        connection.execute("CREATE TYPE Mood AS ENUM ('fine')")
        # DuckDB leaves every letter but A to Z as it is.
        connection.execute('CREATE MACRO "ÖDEME"() AS 1')

        functions = function_or_type_names(connection, "function", built_in=False)
        types = function_or_type_names(connection, "type", built_in=False)

        assert (functions, types) == ({"newest_key", "sum", "pay", "Ödeme"}, {"mood"})
        assert stand_ins(connection) == ["sum"]


def test_table_with_an_odd_letter_in_its_name_is_another_table():
    # lower() makes a "k" of the Kelvin sign. The two would become one table with all columns.
    policy = parse_policy({"limits": LIMITS, "tables": {"main.tasks": {}}})
    with duckdb.connect() as connection:
        connection.execute('CREATE TABLE "tas\u212as" (secret INTEGER)')
        connection.execute("CREATE TABLE Tasks (id INTEGER)")

        info = read_catalog(connection, policy)[("main", "tasks")]

    assert (info.name, info.columns) == ("Tasks", (("id", "INTEGER"),))


def test_macro_named_like_a_function_used_here_does_not_change_the_answer(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path, hidden_seed=1)
    policy = parse_policy({"limits": LIMITS, "tables": {"main.orders": {}}})
    with duckdb.connect(str(path)) as connection:
        before = read_catalog(connection, policy)
        connection.execute("CREATE TABLE _with_1 (x INTEGER)")
        connection.execute("CREATE MACRO lower(x) AS 'other'")
        connection.execute("CREATE MACRO starts_with(x, y) AS false")
        connection.execute("CREATE MACRO current_database() AS 'other'")
        connection.execute("CREATE MACRO duckdb_functions() AS TABLE SELECT 1 AS x WHERE false")

        assert read_catalog(connection, policy) == before
        assert reserved_names(connection, "_with_") == ["_with_1"]
        assert stand_ins(connection) == [
            "current_database",
            "duckdb_functions",
            "lower",
            "starts_with",
        ]
