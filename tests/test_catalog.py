"""What the guard knows about table columns comes from the database, not from the agent."""

import duckdb
import pytest

from guarded_sql_mcp.catalog import TableInfo, read_catalog, reserved_names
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
            engine_name="demo.main.orders",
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

    assert (info.schema, info.name, info.engine_name) == ("hr", "salaries", "demo.hr.salaries")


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
    # The engine reports a view as the tables under it, so its own check of what a query
    # reads could not tell the view from those tables.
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
