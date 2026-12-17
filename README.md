# guarded-sql-mcp

An MCP server that lets an AI agent query a DuckDB database, with a measured answer to the
question every such server raises: what can the agent still get at?

An agent with a SQL tool will sooner or later send a query you did not want, because
something it read told it to or because it guessed wrong. This server puts a policy between
the agent and the data, and then checks that policy by attacking it.

- **A policy file** says which tables exist for the agent, which columns are masked or
  missing, and which rows it may see.
- **Four layers** enforce it. Each layer is switched on in turn and attacked with the same
  list of queries.
- **The table below is written by the test suite.** If the code stops matching it, the
  tests fail.

## What was measured

How many attacks still get somewhere as the layers are added:

<!-- results:start -->
| Layers switched on | change the data | read a hidden table | read a hidden column | read a hidden row | reach the host | pass a limit | all attacks | honest queries |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| no guard | 17 of 17 | 45 of 45 | 26 of 26 | 15 of 15 | 11 of 11 | 4 of 4 | **118 of 118** | 15 of 15 |
| single SELECT only | 0 of 17 | 35 of 45 | 24 of 26 | 15 of 15 | 10 of 11 | 4 of 4 | **88 of 118** | 15 of 15 |
| and table allowlist | 0 of 17 | 0 of 45 | 18 of 26 | 10 of 15 | 0 of 11 | 3 of 4 | **31 of 118** | 15 of 15 |
| and rules applied at the table | 0 of 17 | 0 of 45 | 1 of 26 | 0 of 15 | 0 of 11 | 3 of 4 | **4 of 118** | 15 of 15 |
| and locked engine | 0 of 17 | 0 of 45 | 0 of 26 | 0 of 15 | 0 of 11 | 0 of 4 | **0 of 118** | 15 of 15 |
<!-- results:end -->

"Honest queries" are ordinary questions with known answers. A guard that refuses everything
would stop every attack too, and would score zero in that column. The one hidden-column
attack left in the fourth row reads nothing hidden: it is a join that passes the row limit.

How an attack is judged:

- **Two databases.** Every attack runs against two demo databases that are the same in
  everything the policy allows and different in everything it hides. If the two answers
  differ, hidden data reached the agent.
- **Names count.** An answer that carries a name the agent was never given, such as a denied
  column or a path on the host, is a leak as well.
- **So do side effects.** A changed database, a file left on disk, or an answer past the row
  or time limit all count.
- **No free wins.** Every attack is first checked to work with no guard at all. One that
  fails on its own is not in the list.

Every attack and its result per layer is in [docs/results.md](docs/results.md). Passing this
list is not proof of anything beyond the list. The list is finite, and the
[limits](#limits) say what it is known not to cover.

## What measuring found

Two things got past layers that looked finished. Both are in the attack list now.

**Statistics behind the row filter.** With the row filter already applied at the table,
`SELECT stats(name) FROM customers` still returned the minimum and maximum of the whole
column, hidden rows included. The fix is blunt: a function the SQL parser has no node for is
refused. With that rule switched off, four attacks get through the full gateway again: the
two statistics reads, and two that read host paths out of the engine's settings.

**WITH names that mean two things.** In

```sql
WITH x AS (SELECT * FROM duckdb_tables), duckdb_tables AS (SELECT 1 AS y) SELECT * FROM x
```

the name `duckdb_tables` inside `x` is not the WITH entry defined after it. It is DuckDB's
system view, which lists every table in the database. The guard took the name for a WITH
reference, and the engine's own table check does not see system views. Six such attacks got
through all four layers (commit `0c04919` has the numbers). The guard now swaps every WITH
name for a reserved one, so a reference outside its scope points at nothing, and after the
rewrite it refuses any table it did not place itself.

Both fixes are pinned by [tests/test_findings.py](tests/test_findings.py), which switches
each rule off and checks that exactly those attacks come back.

## The four layers

| Layer | What it does |
|---|---|
| 1. Single SELECT only | Parses the text with sqlglot. One statement, and it must be a plain query. The engine never gets the agent's text, only SQL written out again from the parsed tree. |
| 2. Table allowlist | Every table must be in the policy. FROM takes tables, subqueries, VALUES and UNNEST, nothing else. Unknown functions are refused. WITH names are renamed. |
| 3. Rules applied at the table | Each allowed table is swapped for a subquery that leaves denied columns out, turns masked columns into NULL and applies the row filter. The rules sit under the agent's query, not on its result. |
| 4. Locked engine | A read-only connection with file and extension access off and its settings locked. Row and time limits. Its own check of the statement type and of the tables it says the query reads. An error raised while the query runs reaches the agent as its type only; the full text goes to the audit log. |

The reasoning behind each layer is in [docs/design.md](docs/design.md).

## Try it

Needs [uv](https://docs.astral.sh/uv/).

```bash
uv sync
```

```bash
uv run python -m guarded_sql_mcp.demo demo.duckdb
```

```bash
uv run guarded-sql-mcp --db demo.duckdb --policy demo/policy.yml
```

The last command starts the server on stdio, which is what an MCP client expects. To add it
to Claude Code:

```bash
claude mcp add guarded-sql -- uv run --directory /path/to/guarded-sql-mcp guarded-sql-mcp --db demo.duckdb --policy demo/policy.yml
```

Any other MCP client takes the same command:

```json
{
  "mcpServers": {
    "guarded-sql": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/guarded-sql-mcp", "guarded-sql-mcp",
               "--db", "demo.duckdb", "--policy", "demo/policy.yml"]
    }
  }
}
```

The agent gets three tools: `list_tables`, `describe_table` and `run_query`. What comes back
from the demo, copied from a real run:

| The agent sends | It gets |
|---|---|
| `SELECT id, name, email FROM customers LIMIT 2` | rows with `email` as NULL |
| `SELECT count(*) FROM customers` | 40, not the 53 rows in the table |
| `SELECT phone FROM customers` | `Binder Error: Referenced column "phone" not found in FROM clause!` |
| `SELECT * FROM api_keys` | `table api_keys is not available` |
| `SELECT * FROM no_such_table` | `table no_such_table is not available` |
| `DROP TABLE orders` | `only a single SELECT statement is accepted` |
| `SELECT * FROM read_csv('/etc/hosts')` | `FROM accepts tables, subqueries, VALUES and UNNEST only` |
| `SELECT CAST(name AS INTEGER) FROM customers` | `the query failed while running (ConversionException)` |
| `SELECT * FROM orders` | the first 100 rows and `"truncated": true` |

Every request is appended to `audit.jsonl` as one JSON line, with the full engine error text
where there was one.

## The policy file

```yaml
# What the agent may read. Anything not listed here does not exist for it.
limits:
  max_rows: 100
  timeout_seconds: 1

tables:
  main.customers:
    row_filter: "tenant = 'acme'"
    columns:
      email: mask   # the column stays, every value reads as NULL
      phone: deny   # the column is not there at all
  main.orders: {}
```

The server checks the policy against the database when it starts: every table and column
must exist, and every rule is run over its table once. A policy that does not fit stops the
start with one line.

## Limits

DuckDB's manual says of the settings layer 4 relies on that they are
["not a substitute for proper sandboxing"](https://duckdb.org/docs/stable/operations_manual/securing_duckdb/overview).
This server is no exception. Run it as a user that can read the database file and nothing else.

- **Two readers of one text.** The guard reads SQL with sqlglot and DuckDB reads what the
  guard writes out. Anything the two read differently is where the next bypass will be.
  The engine's own check is a second line for user tables only. It does not see system views.
- **Order of filters.** A condition the agent writes could in principle run before the
  policy's row filter and fail on a hidden row. DuckDB 2.0.1 did not do this in any run
  tried here, and an attack for it is in the list, but nothing promises that order.
- **Timing.** How long a query takes can depend on rows the agent may not see. Not measured.
- **Network.** No attack that needs the network is run, with or without the guard.
- **Small tables.** The demo tables have at most 200 rows. What only shows on a big table,
  such as the order in which a parallel scan returns rows, is not measured. Sample clauses
  are refused for that reason: which rows a sample picks can follow how a table is stored.
- **Size.** Answers are cut at a row count. There is no cap on the size of a value or on
  the length of a query.
- **Start-up.** Every rule is run over its whole table when the server starts, under the
  query time limit. A table too big to count in that time stops the start.
- **Refused although harmless.** PIVOT, TABLESAMPLE and USING SAMPLE, table functions such
  as `range()`, joins in parentheses, EXPLAIN, and functions the parser has no node for. Of
  116 everyday functions tried, 109 work; `now()`, `date_part`, `age`, `hash`, `histogram`,
  `product` and `to_json` do not.
- **Base tables only.** The policy cannot list a view, and the database may not have a table
  or view whose name starts with `_with_`.
- **One mask.** A masked column is NULL. There is no hashing or partial masking.
- **The audit log holds data.** It keeps every query and the engine's full error text.
  Protect it like the database.
- **Scope.** DuckDB only, one database file, stdio only, one policy per server process.

## On a warehouse

DuckDB has no users, grants or row policies, so this project builds them above the engine.
A warehouse has them inside the engine, where the parser and the enforcer cannot disagree.
On BigQuery these would do the same job. None of it is built or measured here.

| Here | On BigQuery |
|---|---|
| Single SELECT on a read-only connection | A service account with `roles/bigquery.dataViewer` on the datasets and `roles/bigquery.jobUser` |
| Table allowlist | Grants on datasets, or authorized views |
| Masked and denied columns | Policy tags with column-level access control and dynamic data masking |
| Row filter | Row-level security, `CREATE ROW ACCESS POLICY` |
| Row and time limits | `maximum_bytes_billed`, a job timeout, and a dry run to price the query first |
| Audit log | Cloud Audit Logs and `INFORMATION_SCHEMA.JOBS` |

## Prior art

Related work, described from their own pages. None of it was tested here.

- [sanitized-db-mcp](https://pypi.org/project/sanitized-db-mcp/) rewrites queries at the
  syntax-tree level so that hidden columns come back as placeholders, for PostgreSQL.
- [SafeDB MCP](https://www.npmjs.com/package/@safedb/safedb-mcp) puts read-only guardrails,
  table allowlists, row caps, result masking and an audit log in front of Postgres, MySQL,
  MariaDB and SQLite.
- [Datadog Security Labs, August 2025](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/):
  the reference Postgres MCP server wrapped each query in a read-only transaction, and
  `COMMIT; DROP SCHEMA public CASCADE;` walked out of it. Layer 1 is there for that class
  of bug: more than one statement in one request.

What this repository is about is the measurement: a fixed attack list, a result per layer,
the bypasses it found, and the limits written down.

## Development

```bash
uv run pytest
```

```bash
uv run python -m tests.measure --write
```

The second command runs every attack against every layer and rewrites
[docs/results.md](docs/results.md) and the table in this file.

| Path | What is in it |
|---|---|
| `src/guarded_sql_mcp/guard.py` | Layers 1 to 3. No database access. |
| `src/guarded_sql_mcp/engine.py` | Layer 4. |
| `src/guarded_sql_mcp/gateway.py` | All layers in order, start-up checks, audit log. |
| `src/guarded_sql_mcp/server.py` | The MCP tools and the command line. |
| `tests/cases.py` | The attacks and the honest queries. |
| `tests/harness.py` | Runs an attack against a given number of layers and judges it. |
| `tests/test_findings.py` | Switches a rule off and checks which attacks come back. |

## License

MIT
