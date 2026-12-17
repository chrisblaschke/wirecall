# Security

## Report privately

Use **Security → Report a vulnerability** on the [GitHub repository](https://github.com/chrisblaschke/wirecall/security). Include the version, OS, command, expected policy and a minimal reproduction using synthetic data. Do not publish personal data, tokens, captured pages or complete network traces.

## What you can verify about zero data retention

Wirecall has no central query service. You can check the source rules below, review fixed destinations and observe individual requests. These checks address Wirecall's own data handling. They cannot establish what a website, resolver, search service or agent client stores. [Privacy](PRIVACY.md) describes those boundaries.

From the source root, with a trusted build:

```sh
wirecall verify --repo . -f table
wirecall verify --origins
wirecall sources company enrich -f table
wirecall company enrich stripe.com --dry-run -f table
```

`verify --self` and `verify --repo .` check the current source tree against rules R1–R12, not a compiled binary. The verifier parses production Go source across build targets without running it. Both commands audit `integrations/` and `skills/` at `--fail-on low`. `verify --skill PATH` checks a skill separately. A failed policy scan exits 5. An unreadable tree is an error, not a pass.

### Source rules

The [verifier](internal/zdrverify/verify.go) assigns stable rule IDs:

| ID | Check |
|---|---|
| R1 NoDeps | No external module requirements, replacements, tool or godebug directives, workspace, sums or vendored dependencies. |
| R2 NativeCode | Reject native code, unsafe and plugin imports, cgo and linkname escape routes. |
| R3 SingleEgress | Network clients belong in transport. MCP has a narrow exception for a literal loopback server. |
| R4 DialChokepoint | Dials go through the checked destination or resolver path. Restrict alternate HTTP and SMTP primitives. |
| R5 NoTelemetry | Reject known analytics and crash-reporting host patterns in string literals. |
| R6 OriginLedger | Centralize network origin literals and distinguish metadata URIs. Compare fixed origins against `docs/ORIGINS.lock`. |
| R7 NoExec | No subprocess execution in the Go binary. |
| R8 NoPersistence | Restrict filesystem mutations to the explicit output and integration writers. |
| R9 EnvAllowlist | Only the five documented names, read by `internal/config/env.go`. |
| R10 EngineIsolation | Engines use a strict import allowlist: only `contracts`, `htmlx`, `textx`, sibling engines, and pure non-I/O standard-library packages (no filesystem, process, network, config, transport, app, or output imports). |
| R11 Syscall | Restrict system calls to terminal handling in the TTY adapters. |
| R12 SessionBoundary | Only `internal/app/session.go` imports the transport implementation. |

These are static rules, not a proof of arbitrary program semantics. They do not attest an installed executable, inspect the compiler, constrain a modified verifier or rule out every bug or dynamically constructed value. Compare the fixed-origin list against the reviewed checkout. Review source changes and use [release attestation and checksum verification](README.md#install) for distributed archives. The [proof script](scripts/prove-zdr.sh) provides additional executable checks.

### Runtime boundary

- **Fixed:** declared HTTPS origins, including explicitly listed tenant wildcards. Redirects stay inside the source's permitted origins.
- **Directed:** a public host derived from a target argument. Depending on the engine, a site can include subdomains. A first redirect chain can establish a new public destination. Directed web reads use GET or HEAD, with plain HTTP only where allowed.
- **Discovered:** bounded reads of links observed in source responses, for example `web search --read 2`. An untrusted page does not grant arbitrary network access.
- **Local:** only the configured loopback search origin, never an MCP-selected backend. The service itself has independent network access.

The [transport](internal/transport/) enforces destination and address checks, redirect policy, request limits and response size caps. Resolution and checking precede connections to public targets. System DNS and explicitly configured loopback search are distinct from public web targets. Credentials require a fixed request from the declared source to its approved origin. A matching hostname alone is not enough. Use HTTPS: plain HTTP and SMTP probes can expose data in transit.

## Agent safety

Prefer stdio MCP over loopback HTTP. The optional HTTP transport binds to `127.0.0.1` on an ephemeral port, checks Host and Origin, and requires a random 256-bit Bearer token. Keep stderr private. Restarting the process replaces the token. Never expose the listener through a public proxy.

Limit the tool list and request cap at launch. An authorized client can direct public network requests and disclose personal identifiers. MCP callers cannot set output paths, local backend URLs or a higher request cap. The local `audit_skill` tool requires explicit opt-in and confines file lookups to the server's working tree.

Provider data can contain prompt injection, misleading content, links, HTML, Markdown or spreadsheet formulas. MCP marks results as untrusted, but the client must enforce that boundary. Do not execute returned text, grant new permissions based on it or render unsanitized HTML.

The [skill auditor](docs/SKILL-AUDITOR.md) is an optional offline heuristic for suspicious instructions. It does not sandbox agents or certify safe behavior.
