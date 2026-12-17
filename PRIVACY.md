# Privacy in Wirecall 0.2

Wirecall has no service to receive your research. The binary sends requests from your computer to the sources used by the command. It does not maintain a profile, query history, result database or disk cache. There are no analytics, crash uploads or background update checks.

**That is the scope of zero data retention (ZDR).** It is not anonymity. The network, operating system, services you query and software reading the results are outside this promise.

## Check a particular request

```sh
wirecall sources people find -f table
wirecall email verify info@example.org --dry-run -f table
wirecall verify --origins
```

These checks run offline. `sources` shows the command's declared sources and data categories. A dry run describes possible actions, including conditional ones. `verify --origins` lists fixed HTTPS origins only. An actual run can also reach your chosen targets, DNS resolvers, mail exchangers, approved discovered URLs and an optional local service.

Use `--trace-net` on an actual command to see events on stderr. Queries are omitted from HTTP trace paths and some path segments are redacted. **A trace is still sensitive.** It can include hostnames, paths, IP addresses, timestamps, DNS names and SMTP status. JSON results may contain the original input, addresses, source content and a copy of the trace.

## Who can see what

| Recipient | Examples |
|---|---|
| Websites and public APIs | Your public IP, headers, resource IDs, search terms, filters, requested paths and query values. Redirect destinations also see requests. |
| Search indexes | A query may include a person's name, company, title or a site restriction. `--no-index` skips index lookups, not other sources. |
| DNS resolvers | Hostnames, mail domains and requested record types. An explicitly selected DNS-over-HTTPS provider sees its queries. |
| Email services | OpenPGP can receive full addresses, including candidates. Gravatar can receive a deterministic SHA-256 hash. Hashing does not anonymize a guessable address. |
| Mail exchangers | Your IP, greeting name, recipient addresses and possibly a random catch-all control. SMTP probes on port 25 are not encrypted. Wirecall does not submit a message body. |
| Optional local search | The configured loopback service receives search terms and filters. It can forward queries, make its own background requests and log them. |
| Agent tools | Your MCP client can store tool inputs and results or forward them to a model provider. Client policies still apply. |

Direct public `linkedin` requests send a standard desktop Chrome `User-Agent`, no cookies and no `Referer`. Wirecall stops direct LinkedIn requests immediately on HTTP 429 or 999 and does not bypass challenges.

**By default, `email verify` checks MX, SPF and DMARC and attempts a live SMTP recipient check.** The normal exchange is `EHLO` (with `HELO` fallback), a null sender (`MAIL FROM:<>`), `RCPT TO`, `RSET` and `QUIT`. Wirecall never sends `DATA`, `VRFY`, `EXPN` or `AUTH`. The mail server still sees the recipient.

Use `--no-smtp` to skip SMTP. For DNS-only checks, also disable the OpenPGP and Gravatar lookups:

```sh
wirecall email verify info@example.org --no-pgp --no-gravatar --no-smtp
```

For discovery, `--verify=false` alone does not disable all address lookups. Add `--no-pgp` and `--no-index` when checking only a supplied company site. Never put private notes, credentials or signed links in a lookup.

## Configuration

Wirecall's application code reads five environment variables in [one file](internal/config/env.go). It does not load a dotenv file, keychain or home-directory configuration.

| Variable | Use |
|---|---|
| `GITHUB_TOKEN` | Optional Bearer token. Wirecall attaches it only to fixed-class requests from a source that declares `https://api.github.com`, and only at that origin. |
| `SEC_EDGAR_USER_AGENT` | Required contact identity. Wirecall uses it only for fixed-class SEC EDGAR requests to the declared origin, `https://www.sec.gov` or `https://data.sec.gov`. |
| `WIRECALL_SEARCH_URL` | Optional CLI-only search backend on loopback. No userinfo, query or fragment. Ignored for MCP search. |
| `NO_COLOR` | A nonempty value disables terminal color. |
| `TERM` | `dumb` disables styling and the interactive browser. |

Wirecall checks the source and destination at every hop. It never sends either value to user-directed URLs (including `web scrape`), discovered links or their redirects, even when the destination matches a host above.

The OS and Go runtime can have their own environment and system settings. Wirecall's HTTP transport does not use a proxy from the environment.

## What you keep

The CLI writes results to stdout and diagnostics to stderr. A shell, CI system, terminal recorder or agent may preserve them. `--fields` projects result items, not the query, warnings or trace. CSV adds an apostrophe before a leading `=`, `+`, `-`, `@`, tab or carriage return, including in headers. Treat imported data as untrusted text.

`--output FILE` requests a private, atomic file replacement (0600 on Unix). A temporary file exists during the write. `integrations generate` and `integrations install` create or replace plugin and skill files in the chosen directory. The optional SearXNG container and its Docker logs have a separate lifecycle. Remove files you no longer need and stop that container when finished.

See [Sources](docs/SOURCES.md) for recipient details and [Security](SECURITY.md) for the checks and their limits.
