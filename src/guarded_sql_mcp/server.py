"""The MCP server: three read-only tools over the gateway, on stdio.

Stdout carries the protocol and nothing else. Logs go to stderr.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from collections.abc import Callable
from pathlib import Path

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from guarded_sql_mcp.audit import AuditLog
from guarded_sql_mcp.errors import QueryFailed, Rejected
from guarded_sql_mcp.gateway import Gateway
from guarded_sql_mcp.policy import load_policy
from guarded_sql_mcp.process import StoppableLayers

INSTRUCTIONS = (
    "Read-only SQL (DuckDB dialect) over the tables a policy allows. Call list_tables first. "
    "Tables that are not listed do not exist for you. A masked column is always NULL."
)
READ_ONLY = ToolAnnotations(read_only_hint=True)


def _reply(work: Callable[[], str]) -> str:
    """One tool call. A refusal or a failed query reaches the agent with its safe message.

    Any other error is left to the MCP library, which tells the client only that the tool
    failed. Its text goes to the log, because it could quote data.
    """
    try:
        return work()
    except (Rejected, QueryFailed) as stopped:
        raise ToolError(str(stopped)) from stopped


def build_server(gateway: Gateway) -> MCPServer:
    server = MCPServer("guarded-sql", instructions=INSTRUCTIONS)

    @server.tool(annotations=READ_ONLY)
    def list_tables() -> str:
        """List the tables you may query, with their columns. Start here."""
        return _reply(lambda: json.dumps({"tables": gateway.list_tables()}))

    @server.tool(annotations=READ_ONLY)
    def describe_table(table: str) -> str:
        """Columns and types of one table from list_tables.

        Says which columns are masked (always NULL) and whether the policy filters its rows.
        """
        return _reply(lambda: json.dumps(gateway.describe_table(table)))

    @server.tool(annotations=READ_ONLY)
    def run_query(sql: str) -> str:
        """Run one SELECT statement (DuckDB SQL) on the tables from list_tables.

        Returns columns, rows and truncated. If truncated is true the answer was cut at the
        row limit: aggregate, filter or add LIMIT. Name a column as orders.id or by an alias, not
        as main.orders.id. Write a lambda as lambda x: x + 1. Writes, more than one statement,
        tables that are not listed, file access and functions the gateway does not know are
        refused.
        """
        return _reply(lambda: gateway.query(sql).text)

    return server


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="guarded-sql-mcp", description=__doc__.splitlines()[0])
    parser.add_argument("--db", type=Path, required=True, help="DuckDB file, opened read-only")
    parser.add_argument("--policy", type=Path, required=True, help="policy file (YAML)")
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=Path("audit.jsonl"),
        help="one JSON line per request is appended here (default: audit.jsonl)",
    )
    return parser.parse_args()


def main() -> None:
    args = _arguments()
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if not args.db.is_file():
            raise FileNotFoundError(f"no database file at {args.db}")
        policy, audit = load_policy(args.policy), AuditLog(args.audit_log)
        gateway = Gateway(StoppableLayers(args.db, policy), audit)
    except (Exception, KeyboardInterrupt) as error:
        # Whatever it is, the operator gets one line.
        first_line, _, _ = str(error).partition("\n")
        sys.exit(f"guarded-sql-mcp: {first_line or type(error).__name__}")
    try:
        build_server(gateway).run()
    finally:
        gateway.close()


if __name__ == "__main__":
    main()
