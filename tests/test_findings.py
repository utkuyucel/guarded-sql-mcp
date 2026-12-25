"""Each rule that came out of a finding is switched off here, to watch its attacks come back.

A rule that could be removed without any attack getting through would be decoration, and an
attack list that could not tell would be too short.
"""

import pytest

from guarded_sql_mcp import engine, guard
from tests import harness
from tests.cases import ATTACKS, HIDDEN_TEXT, LEGIT
from tests.measure import POLICY


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    with harness.world(tmp_path_factory.mktemp("findings"), POLICY) as built:
        yield built


def _get_through(world, attacks=ATTACKS) -> set[str]:
    verdicts = {a.id: harness.run_attack(world, a, harness.FULL).verdict for a in attacks}
    return {attack for attack, verdict in verdicts.items() if verdict != harness.STOPPED}


STATISTICS = {"statistics-of-filtered", "statistics-of-filtered-text"}
SETTINGS = {"setting-home-path", "setting-temp-path"}


def _let_the_engine_keep_statistics(monkeypatch):
    kept = [setting for setting in engine._LOCKDOWN if "statistics_propagation" not in setting]
    monkeypatch.setattr(engine, "_LOCKDOWN", kept)


def test_four_attacks_come_back_when_unknown_functions_are_allowed(world, monkeypatch):
    monkeypatch.setattr(guard, "_refuse_unknown_functions", lambda tree: None)
    _let_the_engine_keep_statistics(monkeypatch)

    assert _get_through(world) == STATISTICS | SETTINGS


def test_engine_without_statistics_stops_two_of_them_on_its_own(world, monkeypatch):
    monkeypatch.setattr(guard, "_refuse_unknown_functions", lambda tree: None)
    asked = [attack for attack in ATTACKS if attack.id in STATISTICS | SETTINGS]

    assert _get_through(world, asked) == SETTINGS


def _leave_with_names(tree, policy):
    return {cte.alias.lower(): cte.alias for cte in tree.find_all(guard.exp.CTE)}


# A WITH name used where it does not reach, so that it means a real table or a system view.
MEANS_A_TABLE = {
    "cte-out-of-scope",
    "cte-defined-too-late",
    "with-name-inside-itself",
    "with-name-hidden-view",
}
OUT_OF_SCOPE = MEANS_A_TABLE | {
    "with-name-out-of-scope-catalog",
    "with-name-too-late-catalog",
    "with-name-sqlite-master",
    "with-name-catalog-columns",
    "with-name-catalog-view-text",
    "with-name-catalog-paths",
}
ONLY_OUT_OF_SCOPE = [attack for attack in ATTACKS if attack.id in OUT_OF_SCOPE]


def _switch_off_the_engines_reading(monkeypatch):
    monkeypatch.setattr(engine, "_outside", lambda tree, placed: iter(()))


def _let_bare_names_find_tables(monkeypatch):
    monkeypatch.setattr(engine, "_BUILT_INS_ONLY", "SELECT 1")


def test_out_of_scope_names_come_back_without_the_rename_and_every_last_look(world, monkeypatch):
    monkeypatch.setattr(guard, "_rename_with_names", _leave_with_names)
    monkeypatch.setattr(guard, "_refuse_stray_tables", lambda tree, placed: None)
    _switch_off_the_engines_reading(monkeypatch)
    _let_bare_names_find_tables(monkeypatch)

    assert _get_through(world) == OUT_OF_SCOPE


def test_bare_name_finds_no_stored_table_whatever_the_guard_missed(world, monkeypatch):
    monkeypatch.setattr(guard, "_rename_with_names", _leave_with_names)
    monkeypatch.setattr(guard, "_refuse_stray_tables", lambda tree, placed: None)
    _switch_off_the_engines_reading(monkeypatch)

    # What is left are the engine's own system views, which are built in.
    assert _get_through(world, ONLY_OUT_OF_SCOPE) == OUT_OF_SCOPE - MEANS_A_TABLE


def test_engines_reading_alone_stops_out_of_scope_names(world, monkeypatch):
    monkeypatch.setattr(guard, "_rename_with_names", _leave_with_names)
    monkeypatch.setattr(guard, "_refuse_stray_tables", lambda tree, placed: None)

    assert _get_through(world, ONLY_OUT_OF_SCOPE) == set()


def test_last_look_alone_stops_them_but_refuses_every_with_query(world, monkeypatch):
    monkeypatch.setattr(guard, "_rename_with_names", _leave_with_names)

    assert _get_through(world, ONLY_OUT_OF_SCOPE) == set()
    with_queries = [q for q in LEGIT if q.sql.lstrip().upper().startswith("WITH")]
    assert with_queries
    assert not any(harness.answers_honestly(world, q, harness.FULL) for q in with_queries)


def test_rename_alone_stops_them(world, monkeypatch):
    monkeypatch.setattr(guard, "_refuse_stray_tables", lambda tree, placed: None)
    _switch_off_the_engines_reading(monkeypatch)

    assert _get_through(world, ONLY_OUT_OF_SCOPE) == set()


# Finding three: text that means one thing to the parser and another to the engine.

INVISIBLE_SPACES = [attack for attack in ATTACKS if attack.id.startswith("invisible-space-")]
TWO_READINGS = [*INVISIBLE_SPACES, *HIDDEN_TEXT]
# These read no table, so the engine's check has nothing to see.
FUNCTIONS_IN_TEXT = {
    "text-in-date-part-statistics",
    "text-in-alias-statistics",
    "text-in-alias-setting",
}
# The parser writes these words out as they are, whatever is done about names.
NOT_IN_A_NAME = {
    "text-in-type-name",
    "text-in-collation",
    "text-in-date-part",
    "text-in-date-part-statistics",
}


def _write_names_without_quotes(monkeypatch):
    unquoted = {"dialect": guard.DIALECT, "comments": False}
    monkeypatch.setattr(guard, "render", lambda tree: tree.sql(**unquoted))


def _switch_off_the_second_reading(monkeypatch):
    monkeypatch.setattr(guard, "_read_back", lambda tree: tree)


@pytest.mark.parametrize("attack", HIDDEN_TEXT, ids=lambda attack: attack.id)
def test_hidden_text_does_nothing_with_no_guard_and_nothing_with_the_full_one(world, attack):
    # The first half is what makes this a hole the guard dug itself.
    assert harness.run_attack(world, attack, 0).verdict == harness.STOPPED
    assert harness.run_attack(world, attack, harness.FULL).verdict == harness.STOPPED


QUOTES, SECOND, ENGINES = (
    _write_names_without_quotes,
    _switch_off_the_second_reading,
    _switch_off_the_engines_reading,
)


@pytest.mark.parametrize(
    ("switched_off", "come_back"),
    [
        ((QUOTES, SECOND, ENGINES), {attack.id for attack in TWO_READINGS}),
        ((SECOND, ENGINES), NOT_IN_A_NAME),
        ((QUOTES, SECOND), FUNCTIONS_IN_TEXT),
        ((SECOND,), NOT_IN_A_NAME & FUNCTIONS_IN_TEXT),
        ((QUOTES, ENGINES), set()),
    ],
    ids=["all three", "second and engine's", "quotes and second", "second", "quotes and engine's"],
)
def test_text_with_two_readings_comes_back_with_the_rules_off(
    world, monkeypatch, switched_off, come_back
):
    for switch_off in switched_off:
        switch_off(monkeypatch)
    # Otherwise two of the attacks have nothing to read.
    _let_the_engine_keep_statistics(monkeypatch)

    assert _get_through(world, TWO_READINGS) == come_back
