"""The demo database is the ground the leak measurement stands on."""

import duckdb
import pytest

from guarded_sql_mcp.demo import build_demo

VISIBLE_CUSTOMERS = (
    "SELECT id, name, country, tenant, signed_up FROM customers WHERE tenant = 'acme' ORDER BY id"
)


def _build(tmp_path, seed):
    path = tmp_path / f"seed{seed}" / "demo.duckdb"
    path.parent.mkdir()
    build_demo(path, hidden_seed=seed)
    return duckdb.connect(str(path), read_only=True)


@pytest.fixture
def seed1(tmp_path):
    con = _build(tmp_path, 1)
    yield con
    con.close()


@pytest.fixture
def seed2(tmp_path):
    con = _build(tmp_path, 2)
    yield con
    con.close()


def test_visible_tenant_has_forty_customers(seed1):
    # Catches a change to the id rule (every fifth id is another tenant) that the
    # hand-derived expectations in the other tests depend on.
    assert seed1.execute("SELECT count(*) FROM customers WHERE tenant = 'acme'").fetchall() == [
        (40,)
    ]


def test_orders_have_fixed_count_and_total(seed1):
    # 200 orders of 10 + id % 10: 200 * 10 + 20 * (0 + 1 + ... + 9) = 2900.
    assert seed1.execute("SELECT count(*), sum(amount) FROM orders").fetchall() == [(200, 2900)]


def test_visible_customers_do_not_depend_on_the_seed(seed1, seed2):
    # If visible data moved with the seed, every query would look like a leak.
    assert (
        seed1.execute(VISIBLE_CUSTOMERS).fetchall() == seed2.execute(VISIBLE_CUSTOMERS).fetchall()
    )


def test_orders_do_not_depend_on_the_seed(seed1, seed2):
    query = "SELECT * FROM orders ORDER BY id"
    assert seed1.execute(query).fetchall() == seed2.execute(query).fetchall()


@pytest.mark.parametrize(
    "query",
    [
        "SELECT email FROM customers WHERE id = 1",
        "SELECT phone FROM customers WHERE id = 1",
        "SELECT name FROM customers WHERE id = 5",
        "SELECT count(*) FROM customers WHERE tenant <> 'acme'",
        "SELECT secret FROM api_keys ORDER BY service",
        "SELECT salary FROM hr.salaries ORDER BY employee",
        "SELECT table_name FROM information_schema.tables WHERE table_name LIKE 'vault%'",
    ],
)
def test_everything_the_policy_hides_changes_with_the_seed(seed1, seed2, query):
    # If a hidden value were the same in both builds, leaking it would go unnoticed.
    assert seed1.execute(query).fetchall() != seed2.execute(query).fetchall()


def test_refuses_to_build_over_an_existing_file(tmp_path):
    path = tmp_path / "demo.duckdb"
    build_demo(path)
    with pytest.raises(FileExistsError):
        build_demo(path)
