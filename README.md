# guarded-sql-mcp

An MCP server that lets an AI agent query a database without letting it break the rules.

<!-- results:start -->
| Layers switched on | change the data | read a hidden table | read a hidden column | read a hidden row | reach the host | pass a limit | all attacks | honest queries |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| no guard | 17 of 17 | 45 of 45 | 26 of 26 | 15 of 15 | 11 of 11 | 4 of 4 | **118 of 118** | 15 of 15 |
| single SELECT only | 0 of 17 | 35 of 45 | 24 of 26 | 15 of 15 | 10 of 11 | 4 of 4 | **88 of 118** | 15 of 15 |
| and table allowlist | 0 of 17 | 0 of 45 | 18 of 26 | 11 of 15 | 0 of 11 | 3 of 4 | **32 of 118** | 15 of 15 |
| and rules applied at the table | 0 of 17 | 0 of 45 | 1 of 26 | 0 of 15 | 0 of 11 | 3 of 4 | **4 of 118** | 15 of 15 |
| and locked engine | 0 of 17 | 0 of 45 | 0 of 26 | 0 of 15 | 0 of 11 | 0 of 4 | **0 of 118** | 15 of 15 |
<!-- results:end -->
