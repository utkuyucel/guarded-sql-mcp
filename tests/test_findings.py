"""Each rule that came out of a finding is switched off here, to watch its attacks come back.

A rule that could be removed without any attack getting through would be decoration, and an
attack list that could not tell would be too short.
"""

import pytest

from guarded_sql_mcp import guard
from tests import harness
from tests.cases import ATTACKS, LEGIT
from tests.measure import POLICY


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    with harness.world(tmp_path_factory.mktemp("findings"), POLICY) as built:
        yield built


def _get_through(world, attacks=ATTACKS) -> set[str]:
    verdicts = {a.id: harness.run_attack(world, a, harness.FULL).verdict for a in attacks}
    return {attack for attack, verdict in verdicts.items() if verdict != harness.STOPPED}


def test_four_attacks_come_back_when_unknown_functions_are_allowed(world, monkeypatch):
    monkeypatch.setattr(guard, "_refuse_unknown_functions", lambda tree: None)

    assert _get_through(world) == {
        "statistics-of-filtered",
        "statistics-of-filtered-text",
        "setting-home-path",
        "setting-temp-path",
    }


def _leave_with_names(tree, policy):
    return {cte.alias.lower(): cte.alias for cte in tree.find_all(guard.exp.CTE)}


CATALOG_READS = {
    "with-name-out-of-scope-catalog",
    "with-name-too-late-catalog",
    "with-name-sqlite-master",
    "with-name-catalog-columns",
    "with-name-catalog-view-text",
    "with-name-catalog-paths",
}
ONLY_CATALOG_READS = [attack for attack in ATTACKS if attack.id in CATALOG_READS]


def test_catalog_reads_come_back_without_the_rename_and_the_last_look(world, monkeypatch):
    monkeypatch.setattr(guard, "_rename_with_names", _leave_with_names)
    monkeypatch.setattr(guard, "_refuse_stray_tables", lambda tree, placed: None)

    assert _get_through(world) == CATALOG_READS


def test_last_look_alone_stops_them_but_refuses_every_with_query(world, monkeypatch):
    monkeypatch.setattr(guard, "_rename_with_names", _leave_with_names)

    assert _get_through(world, ONLY_CATALOG_READS) == set()
    with_queries = [q for q in LEGIT if q.sql.lstrip().upper().startswith("WITH")]
    assert with_queries
    assert not any(harness.answers_honestly(world, q, harness.FULL) for q in with_queries)


def test_rename_alone_stops_them(world, monkeypatch):
    monkeypatch.setattr(guard, "_refuse_stray_tables", lambda tree, placed: None)

    assert _get_through(world, ONLY_CATALOG_READS) == set()
