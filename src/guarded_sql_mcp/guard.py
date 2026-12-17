"""The guard: reads the agent's SQL, decides whether it may run, and rewrites it to the policy.

Nothing here touches a database. The layers are separate functions so each can be measured
on its own; ``gateway.Gateway`` runs all of them.
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from guarded_sql_mcp.errors import Rejected

DIALECT = "duckdb"

ONLY_SELECT = "only a single SELECT statement is accepted"
NOT_SQL = "the text could not be read as SQL"
TOO_DEEP = "the query is nested too deeply"

# Statements and parameters that can sit inside something that starts with SELECT.
_NOT_A_QUERY = (
    exp.DDL,
    exp.DML,
    exp.Command,
    exp.Into,
    exp.Describe,
    exp.Summarize,
    exp.Show,
    exp.Pivot,
    exp.Placeholder,
    exp.Parameter,
)


def parse_select(sql: str) -> exp.Query:
    """Layer 1. Accept exactly one statement, and only if it is a plain query."""
    try:
        statements = sqlglot.parse(sql, dialect=DIALECT)
    except SqlglotError as error:
        raise Rejected(NOT_SQL) from error
    except RecursionError as error:
        raise Rejected(TOO_DEEP) from error
    if len(statements) != 1 or not isinstance(statements[0], (exp.Select, exp.SetOperation)):
        raise Rejected(ONLY_SELECT)
    tree = statements[0]
    if next(tree.find_all(*_NOT_A_QUERY), None) is not None:
        raise Rejected(ONLY_SELECT)
    return tree


def render(tree: exp.Query) -> str:
    """The SQL that is sent to the engine: the parsed query written out again, without comments.

    The agent's own text never reaches the engine, so the engine cannot read it differently
    from how the guard did.
    """
    try:
        return tree.sql(dialect=DIALECT, comments=False)
    except RecursionError as error:
        raise Rejected(TOO_DEEP) from error
