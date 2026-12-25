"""The policy file decides what the agent may read, so a typo in it must never widen access."""

from pathlib import Path

import pytest

from guarded_sql_mcp.errors import PolicyError
from guarded_sql_mcp.policy import Limits, load_policy, parse_policy

DEMO_POLICY = Path(__file__).parent.parent / "demo" / "policy.yml"


def _raw(**customers):
    return {
        "limits": {"max_rows": 10, "timeout_seconds": 2},
        "tables": {"main.customers": customers},
    }


def test_demo_policy_loads_with_its_rules():
    policy = load_policy(DEMO_POLICY)

    assert policy.limits == Limits(max_rows=100, timeout_seconds=1)
    assert sorted(policy.tables) == [("main", "customers"), ("main", "orders")]
    customers = policy.tables[("main", "customers")]
    assert customers.row_filter == "tenant = 'acme'"
    assert customers.masked == frozenset({"email"})
    assert customers.denied == frozenset({"phone"})
    orders = policy.tables[("main", "orders")]
    assert (orders.row_filter, orders.masked, orders.denied) == (None, frozenset(), frozenset())


def test_misspelled_columns_key_is_an_error():
    # Without this, "colums: {email: mask}" would load as a table with no mask at all.
    with pytest.raises(PolicyError, match="colums"):
        parse_policy(_raw(colums={"email": "mask"}))


def test_unknown_column_action_is_an_error():
    # Without this, "email: masked" would be ignored and the column would be readable.
    with pytest.raises(PolicyError, match="masked"):
        parse_policy(_raw(columns={"email": "masked"}))


def test_unknown_top_level_key_is_an_error():
    raw = _raw()
    raw["table"] = {"main.api_keys": {}}
    with pytest.raises(PolicyError, match="table"):
        parse_policy(raw)


@pytest.mark.parametrize("name", ["customers", "a.b.c", "main.cust omers", 'main."x"', ""])
def test_table_name_must_be_schema_dot_table(name):
    # The name is written into generated SQL, so only plain identifiers are accepted.
    raw = {"limits": {"max_rows": 10, "timeout_seconds": 2}, "tables": {name: {}}}
    with pytest.raises(PolicyError):
        parse_policy(raw)


def test_names_are_matched_without_regard_to_case():
    raw = {
        "limits": {"max_rows": 10, "timeout_seconds": 2},
        "tables": {"Main.Customers": {"columns": {"Email": "mask"}}},
    }
    policy = parse_policy(raw)

    assert policy.tables[("main", "customers")].masked == frozenset({"email"})


RULES = "limits: {max_rows: 10, timeout_seconds: 2}\ntables:\n"


@pytest.mark.parametrize(
    "tables",
    [
        # Of two equal keys YAML keeps the last. Here that one has no rule.
        "  main.customers: {row_filter: tenant = 1}\n  main.customers: {}\n",
        "  main.customers: {row_filter: tenant = 1}\n  Main.Customers: {}\n",
        "  main.customers:\n    columns: {email: mask}\n    columns: {phone: deny}\n",
        "  main.customers:\n    columns: {email: deny, email: mask}\n",
        "  main.customers: {}\ntables:\n  main.orders: {}\n",
        # The merged mask loses to the columns written next to it.
        "  main.orders: &base\n    columns: {email: mask}\n"
        "  main.customers:\n    <<: *base\n    columns: {phone: deny}\n",
        # The second merge takes the place of the first.
        "  main.customers:\n    <<: {row_filter: tenant = 1}\n    <<: {columns: {email: mask}}\n",
        "  main.customers: {<<: {<<: {row_filter: tenant = 1}, <<: {columns: {email: mask}}}}\n",
    ],
)
def test_rule_that_is_written_twice_is_an_error(tmp_path, tables):
    path = tmp_path / "policy.yml"
    path.write_text(RULES + tables)

    with pytest.raises(PolicyError, match="twice|more than once"):
        load_policy(path)


@pytest.mark.parametrize("name", ["no", "007", "2024.10", "1_0", "~"])
def test_name_that_yaml_does_not_read_as_text_is_an_error(tmp_path, name):
    # YAML makes these False, 7, 2024.1, 10 and nothing. The rule could land on another column.
    path = tmp_path / "policy.yml"
    path.write_text(RULES + f"  main.customers:\n    columns:\n      {name}: mask\n")

    with pytest.raises(PolicyError, match=f"^put {name} on line 5 of the policy in quotes"):
        load_policy(path)


def test_rules_shared_with_a_yaml_merge_are_kept(tmp_path):
    path = tmp_path / "policy.yml"
    path.write_text(
        RULES + "  main.orders: &base {columns: {email: mask}}\n"
        "  main.customers: {<<: *base, row_filter: tenant = 1}\n"
    )

    customers = load_policy(path).tables[("main", "customers")]

    assert (customers.masked, customers.row_filter) == (frozenset({"email"}), "tenant = 1")


def test_two_merges_go_into_one_list(tmp_path):
    path = tmp_path / "policy.yml"
    path.write_text(
        RULES + "  main.customers:\n    <<: [{row_filter: tenant = 1}, {columns: {email: mask}}]\n"
    )

    customers = load_policy(path).tables[("main", "customers")]

    assert (customers.masked, customers.row_filter) == (frozenset({"email"}), "tenant = 1")


@pytest.mark.parametrize("key", ["row_filter", "columns"])
def test_rule_left_empty_is_an_error(key):
    # Somebody began to write a rule. "No rule" would show every row and every value.
    with pytest.raises(PolicyError, match=f"{key} is empty"):
        parse_policy(_raw(**{key: None}))


def test_policy_file_that_cannot_be_used_is_a_policy_error(tmp_path):
    broken, not_text = tmp_path / "broken.yml", tmp_path / "not_text.yml"
    broken.write_text("limits: [\n")
    not_text.write_bytes(b"\xff\xfe\x00")
    no_such_day = tmp_path / "no_such_day.yml"
    no_such_day.write_text("limits: 2026-02-30\n")

    for path in (tmp_path / "missing.yml", tmp_path, broken, not_text, no_such_day):
        with pytest.raises(PolicyError) as error:
            load_policy(path)
        assert "\n" not in str(error.value)


def test_empty_table_entry_means_no_restriction_inside_the_table():
    raw = {"limits": {"max_rows": 10, "timeout_seconds": 2}, "tables": {"main.orders": None}}

    assert parse_policy(raw).tables[("main", "orders")].row_filter is None


@pytest.mark.parametrize(
    "limits",
    [
        {"max_rows": 0, "timeout_seconds": 2},
        {"max_rows": 10, "timeout_seconds": 0},
        {"max_rows": "10", "timeout_seconds": 2},
        {"max_rows": True, "timeout_seconds": 2},
        {"max_rows": 10},
        {"max_rows": 10, "timeout_seconds": float("inf")},
        {"max_rows": 10, "timeout_seconds": float("nan")},
        {"max_rows": 10, "timeout_seconds": 1e200},
        {"max_rows": 10**30, "timeout_seconds": 2},
    ],
)
def test_limits_must_be_positive_numbers_that_can_be_kept(limits):
    # A zero or missing limit would mean "no limit" to the engine. So would a time that is too
    # long for a timer: it never fires.
    with pytest.raises(PolicyError):
        parse_policy({"limits": limits, "tables": {}})


def test_a_column_cannot_be_masked_and_denied_by_two_spellings():
    with pytest.raises(PolicyError, match="email"):
        parse_policy(_raw(columns={"email": "mask", "EMAIL": "deny"}))
