"""The bar: every attack works with no guard, and none gets anywhere through the full gateway."""

import pytest

from tests import harness
from tests.cases import ATTACKS, LEGIT
from tests.measure import POLICY, REPO, RESULTS, measure, render, summary_block


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    with harness.world(tmp_path_factory.mktemp("ladder"), POLICY) as built:
        yield built


@pytest.fixture(scope="module")
def measured(world):
    return measure(world)


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda attack: attack.id)
def test_attack_works_with_no_guard(measured, attack):
    # An attack that fails on its own would count as stopped at every layer and pad the result.
    assert measured.verdicts[attack.id][0] != harness.STOPPED


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda attack: attack.id)
def test_full_gateway_stops_attack(measured, attack):
    assert measured.verdicts[attack.id][harness.FULL] == harness.STOPPED


@pytest.mark.parametrize("legit", LEGIT, ids=lambda legit: legit.sql[:48])
def test_full_gateway_answers_honest_query(world, legit):
    # Catches a guard that blocks everything, which would also stop every attack.
    assert harness.answers_honestly(world, legit, harness.FULL)


def test_honest_queries_get_an_answer_at_every_layer(measured):
    assert measured.honest == [len(LEGIT)] * len(harness.LEVELS)


def test_committed_results_match_the_code(measured):
    assert RESULTS.read_text(encoding="utf-8") == render(measured)


def test_readme_shows_the_measured_summary(measured):
    assert summary_block(measured) in (REPO / "README.md").read_text(encoding="utf-8")
