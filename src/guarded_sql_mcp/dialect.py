"""How the guard reads SQL: sqlglot's DuckDB dialect, corrected where DuckDB reads otherwise.

Without these corrections an honest query gets a wrong answer or none. They replace methods
inside sqlglot, so tests/test_dialect.py compares every one of them with DuckDB's own answers.
"""

from __future__ import annotations

from sqlglot import exp
from sqlglot.dialects.duckdb import DuckDB
from sqlglot.tokens import TokenType

# The words DuckDB takes for a unit after INTERVAL '3'. sqlglot has another list: it leaves out
# WEEKS, and it takes a D for days, which is the name of the column to DuckDB.
_TIMES = ("MICROSECOND", "MILLISECOND", "SECOND", "MINUTE", "HOUR")
_DATES = ("DAY", "WEEK", "MONTH", "QUARTER", "YEAR", "DECADE")
_LONG_TIMES = ("CENTURY", "CENTURIES", "MILLENNIUM", "MILLENNIA")
_INTERVAL_UNITS = frozenset((*_LONG_TIMES, *(u + s for u in _TIMES + _DATES for s in ("", "S"))))


def _any_of(this: exp.Expression) -> exp.Any:
    return exp.Any(this=exp.Subquery(this=this))


class _Parser(DuckDB.Parser):
    # "->" is always JSON access. DuckDB 2 writes a lambda as "lambda x: x + 1".
    LAMBDAS = {
        token: build for token, build in DuckDB.Parser.LAMBDAS.items() if token != TokenType.ARROW
    }
    # SOME is another word for ANY. The parser makes another tree of it, and the guard, which
    # compares two readings, would refuse it.
    SUBQUERY_PREDICATES = {**DuckDB.Parser.SUBQUERY_PREDICATES, TokenType.SOME: _any_of}

    def _parse_types(self, check_func: bool = False, *args, **kwargs) -> exp.Expression | None:
        # DATE '2026-01-31'::VARCHAR is a date first and text after that. The parser would take
        # '2026-01-31'::VARCHAR first.
        type_ = super()._parse_types(check_func, *args, **kwargs)
        text = self._parse_string() if check_func and isinstance(type_, exp.DataType) else None
        return type_ if text is None else exp.Cast(this=text, to=type_)

    def _parse_interval_span(
        self, this: exp.Expression, parse_function_unit: bool = True
    ) -> exp.Interval:
        # INTERVAL '30 min' stays in one piece. Taken apart it is INTERVAL '30' MIN, and that is
        # 30 seconds to DuckDB. In INTERVAL '3' "weeks" the word is the name of the column.
        word = self._curr
        is_unit = word is not None and word.token_type != TokenType.IDENTIFIER
        has_unit = is_unit and word.text.upper() in _INTERVAL_UNITS
        unit = self._parse_var(any_token=True, upper=True) if has_unit else None
        return exp.Interval(this=this, unit=unit)


DIALECT = DuckDB()
DIALECT.parser_class = _Parser
DIALECT.VALID_INTERVAL_UNITS = _INTERVAL_UNITS
# A JSON path stays as it is written. Taken apart, '$.og:title' comes out as '$.og.title'.
DIALECT.to_json_path = lambda path: path
