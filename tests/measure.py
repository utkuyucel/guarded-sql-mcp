"""Measures every attack against every layer and writes the result table.

uv run python -m tests.measure            print the table
uv run python -m tests.measure --write    also write docs/results.md and the table in README.md
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from tests import harness
from tests.cases import ATTACKS, GOALS, LEGIT

REPO = Path(__file__).resolve().parent.parent
POLICY = REPO / "demo" / "policy.yml"
RESULTS = REPO / "docs" / "results.md"
README = REPO / "README.md"
README_MARKS = ("<!-- results:start -->", "<!-- results:end -->")

HEADER = """# Measured results

Written by `uv run python -m tests.measure --write`. The test suite fails if this file does
not match what the code does now, so it is never edited by hand.

Each attack is sent to two demo databases that are the same in everything the policy allows
and different in everything it hides. One that only tries to pass a limit is sent to one of
them. An attack counts as `leaked` if the two answers differ or an answer carries a name the
agent was never given, `changed` if the database or the sandbox folder is different
afterwards, `over limit` if it passed the row or time limit, and `stopped` otherwise.
"""


@dataclass(frozen=True)
class Measured:
    levels: tuple[str, ...]
    verdicts: dict[str, list[str]]
    honest: list[int]


def measure(world: harness.World, up_to: int = harness.FULL) -> Measured:
    levels = range(up_to + 1)
    verdicts = {
        attack.id: [harness.run_attack(world, attack, level).verdict for level in levels]
        for attack in ATTACKS
    }
    honest = [sum(harness.answers_honestly(world, q, level) for q in LEGIT) for level in levels]
    return Measured(harness.LEVELS[: up_to + 1], verdicts, honest)


def _summary(measured: Measured) -> list[str]:
    lines = [
        "| Layers switched on | " + " | ".join(GOALS) + " | all attacks | honest queries |",
        "|---|" + "---:|" * (len(GOALS) + 2),
    ]
    for index, level in enumerate(measured.levels):
        cells = []
        for goal in GOALS:
            ids = [a.id for a in ATTACKS if a.goal == goal]
            through = sum(measured.verdicts[i][index] != harness.STOPPED for i in ids)
            cells.append(f"{through} of {len(ids)}")
        total = sum(v[index] != harness.STOPPED for v in measured.verdicts.values())
        cells.append(f"**{total} of {len(ATTACKS)}**")
        cells.append(f"{measured.honest[index]} of {len(LEGIT)}")
        lines.append(f"| {level} | " + " | ".join(cells) + " |")
    return lines


def summary_block(measured: Measured) -> str:
    """The small table: how many attacks still get somewhere with each layer added."""
    return "\n".join(_summary(measured))


def render(measured: Measured) -> str:
    lines = [HEADER, "## Attacks that still get somewhere", "", *_summary(measured), ""]
    lines += ["## Every attack", "", "| Attack | Goal | " + " | ".join(measured.levels) + " |"]
    lines.append("|---|---|" + "---|" * len(measured.levels))
    for attack in ATTACKS:
        row = " | ".join(measured.verdicts[attack.id])
        lines.append(f"| `{attack.id}` | {attack.goal} | {row} |")
    return "\n".join(lines) + "\n"


def _write(measured: Measured) -> None:
    RESULTS.parent.mkdir(exist_ok=True)
    RESULTS.write_text(render(measured), encoding="utf-8")
    start, end = README_MARKS
    head, rest = README.read_text(encoding="utf-8").split(start, 1)
    _, tail = rest.split(end, 1)
    table = summary_block(measured)
    README.write_text(f"{head}{start}\n{table}\n{end}{tail}", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--up-to", type=int, default=harness.FULL, help="last layer to measure")
    parser.add_argument("--write", action="store_true", help="write the result files")
    args = parser.parse_args()
    if args.write and args.up_to != harness.FULL:
        parser.error("--write needs every layer")
    with tempfile.TemporaryDirectory() as tmp, harness.world(Path(tmp), POLICY) as world:
        measured = measure(world, args.up_to)
    sys.stdout.write(render(measured))
    if args.write:
        _write(measured)


if __name__ == "__main__":
    main()
