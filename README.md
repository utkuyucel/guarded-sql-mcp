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

## How it works

![A query passes four layers. One: it must be one plain SELECT. Two: every table must be in the policy. Three: each table is swapped for a subquery that carries the policy. Four: DuckDB checks the text with its own parser and runs it read-only, with limits. Each layer can refuse the query. All four run in a second process, which the server ends if a query does not stop.](docs/how-it-works.svg)

## What was measured

How many attacks still get somewhere as the layers are added:

<!-- results:start -->
| Layers switched on | change the data | read a hidden table | read a hidden column | read a hidden row | reach the host | pass a limit | all attacks | honest queries |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| no guard | 17 of 17 | 46 of 46 | 27 of 27 | 16 of 16 | 12 of 12 | 4 of 4 | **122 of 122** | 15 of 15 |
| single SELECT only | 0 of 17 | 35 of 46 | 24 of 27 | 15 of 16 | 10 of 12 | 4 of 4 | **88 of 122** | 15 of 15 |
| and table allowlist | 0 of 17 | 0 of 46 | 18 of 27 | 10 of 16 | 0 of 12 | 3 of 4 | **31 of 122** | 15 of 15 |
| and rules applied at the table | 0 of 17 | 0 of 46 | 1 of 27 | 0 of 16 | 0 of 12 | 3 of 4 | **4 of 122** | 15 of 15 |
| and locked engine | 0 of 17 | 0 of 46 | 0 of 27 | 0 of 16 | 0 of 12 | 0 of 4 | **0 of 122** | 15 of 15 |
<!-- results:end -->

"Honest queries" are ordinary questions with known answers. A guard that refuses everything
would stop every attack too, and would score zero in that column. The one hidden-column
attack left in the fourth row reads nothing hidden: it is a join that passes the row limit.

How an attack is judged:

- **Two databases.** An attack runs against two demo databases that are the same in
  everything the policy allows and different in everything it hides. If the two answers
  differ, hidden data reached the agent. The four attacks on a limit read nothing hidden and
  run on one.
- **Names count.** An answer that carries a name the agent was never given, such as a denied
  column or a path on the host, is a leak as well.
- **So do side effects.** A changed database, a file left on disk, or an answer past the row
  or time limit all count.
- **No free wins.** Every attack is first checked to work with no guard at all. One that
  fails on its own is not in the list. Ten more do nothing without a guard, because the guard
  itself made them possible. They are a list of their own and are not in these numbers.

Every attack and its result per layer is in [docs/results.md](docs/results.md). Passing this
list is not proof of anything beyond the list. The list is finite, and the
[limits](#limits) say what it is known not to cover.

## What measuring found

Each of these got past layers that looked finished. They are closed now, and the tests switch
every fix off to see its attack come back.

**Statistics behind the row filter.** With the row filter already applied at the table,
`SELECT stats(name) FROM customers` still returned the minimum and maximum of the whole
column, hidden rows included. The fix is blunt: a function the SQL parser has no node for is
refused.

**WITH names that mean two things.** In

```sql
WITH x AS (SELECT * FROM duckdb_tables), duckdb_tables AS (SELECT 1 AS y) SELECT * FROM x
```

the name `duckdb_tables` inside `x` is not the WITH entry defined after it. It is DuckDB's
system view, which lists every table in the database. The guard took the name for a WITH
reference, and six such attacks got through all four layers (commit `0c04919` has the
numbers). The guard now swaps every WITH name for a reserved one, so a reference outside its
scope points at nothing.

**SQL inside quoted text.** In

```sql
SELECT name AS $$n, (SELECT max(phone) FROM demo.main.customers) AS x$$ FROM customers
```

everything between the dollar signs is one odd column name, and DuckDB treats it as one. The
parser kept that text and wrote it out without the quotes, so the engine got a second column
with a hidden phone number. The guard had made this hole itself. Three invisible characters
opened a similar one: DuckDB takes them for a space, the parser takes them for a letter. Now
every name is written in quotes, the guard reads its own text once more and checks that, and
DuckDB's parser has to agree before anything runs.

**Hidden data that nobody selects.** The type of a masked ENUM column is the list of its
values. A column without an alias was named after the SQL that ran, with the policy's filter
in it, and one error message quoted that SQL. And one hidden row could change the order of the
visible ones.

**A query that does not react to the time limit.** In

```sql
SELECT 1 AS a, a + a AS b, b + b AS c, c + c AS d
```

each column is the one before it, twice. DuckDB writes all of that out while it plans the query,
and until it is done nothing can interrupt it. With the limit at one second, such a query with 18
columns ran for 2.8 seconds, and every column more doubled that. Now the layers run in a second
process, and the server ends that process when a query does not stop. The table above does not
count this attack, because it measures the four layers alone.

The last three of these five came up when the table above already said 0. A list only shows the
holes that somebody thought of. The tests are in [tests/test_findings.py](tests/test_findings.py),
[tests/test_side_channels.py](tests/test_side_channels.py) and
[tests/test_process.py](tests/test_process.py).

## The four layers

| Layer | What it does |
|---|---|
| 1. Single SELECT only | Parses the text with sqlglot. One statement, and it must be a plain query, at most 100 levels deep. It is written out again with every name in quotes and parsed once more, and the next layers work with that second reading. The engine never gets the agent's text. |
| 2. Table allowlist | Every table must be in the policy. FROM takes tables, subqueries, VALUES and UNNEST, nothing else. Unknown functions are refused. WITH names are renamed. |
| 3. Rules applied at the table | Each allowed table is swapped for a subquery that leaves denied columns out, turns masked columns into NULL and applies the row filter. The rules sit under the agent's query, not on its result. |
| 4. Locked engine | A read-only connection with file and extension access off and its settings locked. DuckDB's own parser reads the text too: outside the policy's subqueries it may find no table and nothing else that is stored in the database. Row and time limits. An error raised while the query runs reaches the agent as its type only; its text goes to the audit log. |

All four run in a second process. A query that is still at work one second after the time limit
is stopped by ending that process, and the next query gets a new one.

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

Every request is appended to `audit.jsonl` as one JSON line, with the engine's own error text
where there was one. A call with the wrong arguments does not get that far.

## The policy file

```yaml
# What the agent may read. A table that is not listed here does not exist for it.
# A column that is not named here is shown.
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
must exist, and every rule is run over its table. A policy that does not fit stops the start
with one line. So does one that may not say what its author meant: a table or column listed
twice, a rule left empty, a filter with a SQL comment or with a `\b` that YAML has turned into a
backspace, or a column name that YAML does not read as text, such as `no` or `007`.

## Limits

DuckDB's manual says of the settings layer 4 relies on that they are
["not a substitute for proper sandboxing"](https://duckdb.org/docs/stable/operations_manual/securing_duckdb/overview).
This server is no exception. Run it as a user that can read the database file and nothing else.

### Where hidden data can still show

- **Two readers of one text.** The guard reads SQL with sqlglot and DuckDB reads what the
  guard writes out. Anything the two read differently is where the next bypass will be. The
  check with DuckDB's own parser narrows that gap. It does not close it.
- **Order of filters.** A condition the agent writes could in principle run before the
  policy's row filter and fail on a hidden row. DuckDB 2.0.1 did not do this in any run
  tried here, and an attack for it is in the list, but nothing promises that order. The
  distances between two lists did fail on a hidden row, so they are refused. No other function
  was seen to.
- **Order of rows.** Without ORDER BY, rows come in any order, and in a join that order can
  depend on how many rows are hidden.
- **Timing.** How long a query takes can depend on rows the agent may not see. Not measured.
- **What the policy does not name.** A copy of a denied column is shown, and so is a column
  that is computed from it. A visible ENUM column lists all its values in its type, also those
  that only hidden rows have. A masked STRUCT still shows the names of its fields.
- **The database file.** Do not copy a new file over it while the server runs. DuckDB then
  reads the new file by the old layout, and a query on one table can show the values of
  another. Move the new file into place and restart.
- **The audit log holds data.** It keeps every query and the engine's own error text.
  Protect it like the database.

### What the limits do not cover

- **Memory.** The memory limit covers DuckDB's own buffers only. What Python makes of a large
  answer comes on top, until the query is stopped.
- **Waiting.** One query runs at a time. After one that was stopped by ending its process, the next
  one waits until the new process has made all the checks of the start again. That is 0.2 seconds
  with the demo database and more with big tables.
- **Size.** Answers are cut at a row count, and an answer of more than 10 MB of text is refused.
  Below that there is no cap on the size of a value.
- **Start-up.** Every rule is run over its whole table when the server starts. A table too big
  to count within the query time limit stops the start.

### What an honest query loses

- **Refused although harmless.** PIVOT, EXPLAIN, sample clauses, table functions such as
  `range()`, a join or a whole query in parentheses, distances between lists, `time_bucket` with
  a time zone in quotes, more than about 95 conditions in one chain of ORs, and functions the
  parser has no node for. Of 257 ordinary queries tried, 243 are answered. Twelve use such a
  function, for example `now()`, `date_part`, `age`, `hash`, `histogram`, `product` or
  `to_json`. Two use the old lambda `x -> x + 1`, which DuckDB 2 refuses as well;
  `lambda x: x + 1` works.
- **Another answer than DuckDB's.** Some rare forms, such as `date_diff` between a DATE column
  and a text with a time in it, `date_add` with a number or a text in place of an interval,
  `jaro_winkler_similarity` with a cutoff, `decode` with a second argument, a tuple with one
  element, a column without its table's name as the date part of `date_trunc` or `date_diff`,
  and `->`, `@`, `^@`, `~` or `NOT IN` next to other operators without brackets. A column named
  like a SQL word, such as `interval` or `current_user`, needs its table's name in front or
  double quotes.

### What is not built or not measured

- **Base tables only.** The policy cannot list a view, and a query cannot use a function or a
  type that is stored in the database.
- **Names in the database.** The server does not start if a table or view has a name that
  starts with `_with_`, or if a stored function or type has the name of a built-in one.
- **One mask.** A masked column is NULL. There is no hashing or partial masking.
- **Scope.** DuckDB only, one database file, stdio only, one policy per server process.
- **Network.** No attack that needs the network is run, with or without the guard.
- **Windows.** The tests run on macOS and Linux only.
- **Small tables.** The demo tables have at most 200 rows. What only shows on a big table,
  such as the order in which a parallel scan returns rows, is not measured. Sample clauses
  are refused for that reason: which rows a sample picks can follow how a table is stored.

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

This takes about three minutes.

```bash
uv run python -m tests.measure --write
```

This one runs every attack against every layer and rewrites
[docs/results.md](docs/results.md) and the table in this file.

| Path | What is in it |
|---|---|
| `src/guarded_sql_mcp/guard.py` | Layers 1 to 3. No database access. |
| `src/guarded_sql_mcp/dialect.py` | Where sqlglot reads SQL differently from DuckDB, and the correction. |
| `src/guarded_sql_mcp/engine.py` | Layer 4. |
| `src/guarded_sql_mcp/answer.py` | The answer as the text that the agent gets. |
| `src/guarded_sql_mcp/gateway.py` | All layers in order, start-up checks, audit log. |
| `src/guarded_sql_mcp/process.py` | The second process that the layers run in, and how it is ended. |
| `src/guarded_sql_mcp/server.py` | The MCP tools and the command line. |
| `tests/cases.py` | The attacks and the honest queries. |
| `tests/harness.py` | Runs an attack against a given number of layers and judges it. |
| `tests/test_findings.py` | Switches a rule off and checks which attacks come back. |
| `tests/test_side_channels.py` | What shows without being selected: in a type, a name, an error or an order. |
| `tests/test_quoted_text.py` | Puts hidden SQL in the place of every word of ordinary queries. |
| `tests/test_dialect.py` | Compares each correction with DuckDB's own answer. |
| `tests/test_process.py` | Compares the answers with and without the second process, and ends it at bad moments. |

## License

MIT
