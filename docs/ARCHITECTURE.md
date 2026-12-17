# Wirecall 0.2 architecture

Wirecall is one Go program with two adapters: CLI and MCP. A command performs one bounded research task. Multi-step decisions live in [Markdown playbooks](../skills/), not in a background workflow runner.

```text
cmd/wirecall → internal/cli ────────┐
                    └─ internal/mcp ├─ internal/app → registry → engine
                                    │                       ↓ contracts.Net
                                    └─ session.go → internal/transport → network
```

## One registry

Each [engine](../internal/contracts/engine.go) exposes three methods:

- `Spec()` declares a path, typed arguments, examples, limits, fixed sources, directed request scope, item type and optional MCP metadata.
- `Plan(input)` describes targets and disclosures without I/O. Symbolic targets stand in for unknown MX hosts or result URLs.
- `Run(context, input, env)` returns structured records and source status. It can request HTTP, DNS or SMTP operations through `env.Net`, or search through `env.Search`.

Per-domain files in [internal/app](../internal/app/) register engines at startup. The registry rejects invalid specs, duplicate names and overlapping paths. Specs drive command help, `commands --json`, `schema`, `sources` and MCP tool definitions. The CLI's `lookup` command selects a registered path without doing a preliminary network lookup.

[Catalog operations](../connectors/providers/) are data, not executable plugins. The catalog validates provider origins and read-only operations. Search indexes them locally. The planner checks parameters and builds the request for `api run`. Catalog operations use the same session boundary as other engines.

## One invocation

1. The CLI parses typed flags and positionals. MCP accepts only advertised input properties. Both normalize values against the spec.
2. A dry run stops at `App.Plan`. No session is created. Human plans end with `Network requests made: 0`. JSON plans carry `network_requests_made: 0`.
3. `App.Run` applies defaults, caps and a deadline. Offline commands receive a network implementation that denies calls. Other commands receive one session. A batch creates a separate invocation per line.
4. The session enforces the [four destination classes](../SECURITY.md#runtime-boundary), validates addresses and redirects, selects headers and counts network events. Search fans out over the same session and fuses ranked hits. Temporary state belongs to the invocation.
5. The app fills in the result envelope. The CLI renders records, or MCP wraps the result for the agent. The session closes after the run.

The CLI accepts up to 500 requests per invocation. MCP applies the smaller of its launch cap (at most 100) and the engine's normal cap. `--limit` controls records, not network requests. A single result may require multiple sources.

For CLI searches, `WIRECALL_SEARCH_URL` can select a compatible JSON search backend on loopback, such as [SearXNG](../README.md#optional-local-search). This replaces built-in index calls only. The backend controls its own logs and downstream requests. MCP ignores this setting.

## Reading a result

[EngineResult](../internal/contracts/result.go) has schema version `2.0`. `ok` indicates whether the command failed. `partial` and `warnings` indicate coverage gaps even on success. `count` counts `items`. `sources` reports participation and failures. `network` summarizes HTTP, DNS, SMTP and bytes received. `--trace-net` also emits JSON events on stderr.

[Records](../internal/contracts/records.go) distinguish observations from inferences. `evidence` identifies a field, source and extraction method, with a URL when available. Confidence is a heuristic, not a calibrated probability. Scores from different record types are not comparable.

JSON and compact JSON retain the envelope. JSONL streams items and sends a summary to stderr for each invocation. Concurrent batches do not preserve input order. Keep identifying fields in the selected output. CSV flattens explicitly requested dot paths and otherwise serializes nested values as JSON strings. To prevent spreadsheet formulas, the CSV writer prefixes a leading `=`, `+`, `-`, `@`, tab or carriage return with an apostrophe in headers and data. JSON preserves original values. Human output prioritizes comparison fields. Markdown includes scraped document content.

## MCP

`wirecall mcp` speaks newline-delimited JSON-RPC on stdio. `--http` instead starts a single authenticated loopback endpoint at `/mcp`. The listener checks Host, Origin and a random Bearer token. There is no public bind flag. Use stdio unless the client requires HTTP.

Default tools:

| Area | Tools |
|---|---|
| Web | `web_search`, `web_scrape`, `web_map` |
| LinkedIn | `linkedin_search`, `linkedin_lookup` |
| Identity | `people_find`, `people_enrich`, `email_find`, `email_verify` |
| Company | `company_research`, `company_jobs` |
| Discussions and sites | `social_search`, `seo_audit` |
| Catalog | `api_search`, `api_call` |

`email_verify` attempts a live SMTP recipient check by default. For DNS-only checks set `no_smtp`, `no_pgp` and `no_gravatar` to `true`. [Email disclosures](../PRIVACY.md#who-can-see-what)

`linkedin_lookup` routes a public URL. `social_search` selects an engine by platform. `company_research` runs `company enrich`. See `tools/list` for live schemas, including underscore-separated MCP argument names.

- `--tools web_search,web_scrape` replaces the defaults. `--tools +company_filings` adds an individual engine. Names in this filter precede any `--tool-prefix`.
- `--tools +audit_skill` enables the otherwise hidden local skill checker. Paths must be local to the server's working directory.
- No MCP argument can select a local backend, write output files or increase the server's request ceiling.
- Responses flag `untrusted_provider_output: true` in structured content. Text has a corresponding source and origins envelope. The delimiters are not a substitute for client-side controls.

## Verification and extension

The [twelve source rules](../SECURITY.md#source-rules) restrict dependencies, egress, persistence, environment reads and engine capabilities. The fixed-origin list comes from specs and the embedded catalog. It is intentionally different from a trace of one invocation. See [Contributing](../CONTRIBUTING.md) for the test and review process.
