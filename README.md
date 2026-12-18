# Wirecall

Wirecall is a local CLI and MCP server for public web research. Find a public LinkedIn profile, check who's hiring, inspect mail routing or extract a page as Markdown. One Go binary, **zero external dependencies, zero telemetry and verifiable zero data retention**.

```sh
wirecall linkedin company stripe
wirecall company jobs stripe.com --query engineer --location Remote -n 5
wirecall web scrape https://stripe.com/jobs --md
```

Wirecall has no backend and keeps no query history or results unless you save them. **Public sites still receive the requests you authorize.** They, DNS resolvers, mail servers and your agent client may keep logs. Preview requests offline with `--dry-run`. [What leaves your machine](PRIVACY.md)

Run [`scripts/prove-zdr.sh`](scripts/prove-zdr.sh) from a checkout. It checks the source (Go AST rules R1–R12), compares fixed destinations with [`docs/ORIGINS.lock`](docs/ORIGINS.lock) and tests offline plans in a Linux network namespace (`unshare -n`, where available). Add `--live` to compare destinations observed by `strace` with `--trace-net` for a real request. [Scope and limits](SECURITY.md)

## Install

Build from a checkout with Go 1.26.11:

```sh
CGO_ENABLED=0 go build -trimpath -o wirecall ./cmd/wirecall
./wirecall version
./wirecall verify --repo .
```

Put the binary on your `PATH`, or substitute `./wirecall` in the examples below.

Once **v0.3.0 is tagged**, install the pinned version:

```sh
CGO_ENABLED=0 go install github.com/chrisblaschke/wirecall/cmd/wirecall@v0.3.0
```

Once [release assets](https://github.com/chrisblaschke/wirecall/releases) are published, verify the archive **before extracting it**. Example for Linux x86-64, in an empty directory:

```sh
repo=chrisblaschke/wirecall
archive=wirecall_linux_amd64.tar.gz
gh release download v0.3.0 -R "$repo" -p "$archive" -p checksums.txt &&
gh attestation verify "$archive" --repo "$repo" &&
grep -F "  $archive" checksums.txt | sha256sum -c - &&
tar -xzf "$archive"
```

The release workflow targets Linux, macOS and Windows on amd64 and arm64. [Homebrew](packaging/homebrew/wirecall.rb) and [npm](packaging/npm/) files are templates, not published installation channels.

## Start with what you have

```sh
wirecall lookup stripe.com
wirecall lookup https://go.dev/ref/mem
wirecall lookup "Satya Nadella @ Microsoft" --dry-run
wirecall lookup https://www.linkedin.com/company/stripe/
wirecall lookup info@example.org --dry-run
```

`lookup` chooses a command locally. LinkedIn profile, company and job paths take precedence over ordinary URLs. A bare domain runs company research. A name runs people search. An address runs email verification, which can disclose the full address. Use the explicit commands for finer control.

### LinkedIn and people

```sh
wirecall linkedin search "software engineer" --company Stripe -n 5
wirecall linkedin profile satyanadella --json
wirecall linkedin jobs "platform engineer" --remote --posted week
wirecall people find "Satya Nadella" --company Microsoft
wirecall people enrich github:octocat
```

Direct public `linkedin` requests send a standard desktop Chrome `User-Agent`, no cookies and no `Referer`. Wirecall stops requests to LinkedIn immediately on HTTP 429 or 999. It does not bypass challenges or sign-in walls.

Inspect `evidence` for the URL and method behind a field. A snippet is not a current profile. Compare public accounts before merging identities.

### Email

```sh
wirecall email find "Alex Smith" --domain example.org --no-index --no-pgp --verify=false
wirecall email verify info@example.org --no-pgp --no-gravatar --no-smtp
wirecall email verify info@example.org --dry-run
```

**By default, `email verify` checks MX, SPF and DMARC and attempts a live SMTP recipient check.** It sends `EHLO` (with `HELO` fallback), a null sender (`MAIL FROM:<>`), `RCPT TO`, `RSET` and `QUIT`. It never sends `DATA`, `VRFY`, `EXPN` or `AUTH`.

Use `--no-smtp` to skip the recipient check. For DNS-only verification, also pass `--no-pgp --no-gravatar` as in the second example. Otherwise OpenPGP can receive the full address and Gravatar its hash. These defaults also apply to inferred candidates checked by `email find`.

### Company, social and SEO

```sh
wirecall company enrich stripe.com --json
wirecall company tech stripe.com
wirecall company jobs linear.app --ats ashby
wirecall company filings "Microsoft Corporation" --registry gleif
wirecall social hn "SQLite" --since 7d
wirecall social news "database migration" -n 5
wirecall social youtube "Go compiler"
wirecall seo audit https://example.org
wirecall seo dns example.org
wirecall seo headers https://example.org --tls
```

For a domain you manage, `seo subdomains` lists names from public certificate logs and web archives. A historical record does not mean a site is still online. [Source guide](docs/SOURCES.md)

For SEC EDGAR requests set `SEC_EDGAR_USER_AGENT` to your real organization and contact email. GitHub works anonymously within its limits. An optional `GITHUB_TOKEN` raises those limits.

### Web and free APIs

```sh
wirecall web search "Go memory model" --engines bing,ddg,wikipedia -n 8
wirecall web search "Go memory model" --read 2 --objective "synchronization"
wirecall web scrape https://go.dev/ref/mem --as markdown --md
wirecall web map https://go.dev --depth 1 -n 10

wirecall api browse
wirecall api providers
wirecall api search "github"
wirecall api inspect github.repo
wirecall api run wikipedia.summary -i '{"title":"Ada_Lovelace"}'
```

`web scrape` extracts RSS and Atom entries. Use `--as json` for structured titles, links, dates, authors and summaries in the page’s `content` field. If Wirecall detects an access challenge in the response, it reports `challenge_required` without trying to solve it.

`api browse` is an offline terminal picker. Press `/` to filter, arrows to move and Enter to print a command without executing it. The catalog only supports declared, read-only operations.

## Coverage and limits

| Task | Wirecall | Where it stops |
|---|---|---|
| LinkedIn | Logged-out profiles, company pages, guest jobs and indexed references | No account sessions, private connections or guaranteed coverage. Sites may wall or rate-limit your IP. |
| Contact research | Public pages, cross-source matches, published addresses and labeled guesses | No private contact database. Names collide and snippets age. |
| Email checks | Syntax, DNS and live SMTP recipient checks by default, without sending mail | Port 25 may be blocked. Greylisting and catch-all domains make results inconclusive. Acceptance does not prove delivery or ownership. |
| Hiring | Public boards including Greenhouse, Lever and Ashby | A missing board or truncated page is not evidence of zero jobs. |
| Web | Search indexes, HTML extraction, links and sitemaps | No browser or JavaScript rendering. Some indexes refuse automated requests. |
| Reddit | Search-index links and snippets | Reddit [announced the shutdown of unauthenticated JSON access in May 2026](https://reddit.com/r/modnews/comments/1tq9vxo/protecting_communities_from_scrapers_and_platform). No direct thread or comment feed. |
| Privacy | No Wirecall service receives the query | Independent sources and clients have their own logs and terms. |

Public data is not permission to republish or contact someone. Check applicable terms, rate limits and privacy obligations.

## Shell pipelines

```sh
wirecall linkedin jobs engineer -n 10 --fields title,company,url --csv
wirecall web search "Go 1.26" --json | jq '.items[] | {title,url}'
printf '%s\n' stripe.com linear.app | wirecall company enrich - --concurrency 2 --jsonl
wirecall web scrape https://go.dev/ref/mem --md -o memory-model.md
```

- `auto` gives a table on a terminal and JSON in a pipe. `-f` accepts `table`, `json`, `jsonl`, `compact` (single-line JSON), `csv` and `md`. `-o` atomically replaces an output file with mode 0600 on Unix.
- CSV prefixes cells starting with `=`, `+`, `-`, `@`, a tab or a carriage return with an apostrophe to prevent formula evaluation. Use JSON for the original values.
- JSON schema `2.0` carries `items`, `sources`, `warnings`, `partial`, `network` and `error`. `--fields` projects items, not metadata. `--jsonl` writes one item per stdout line and a `"kind":"summary"` line to stderr per invocation.
- A positional `-` reads one target per line. Batch mode streams JSONL in completion order. `--concurrency` controls workers, not a shared request allowance.
- Exit codes: `0` success (including partial or empty lists), `1` runtime, `2` usage, `3` configuration, `4` policy, `5` audit, `6` upstream refusal, `7` single-target not found.

## MCP and agent playbooks

```sh
wirecall mcp
wirecall mcp --tools web_search,web_scrape --max-requests 10 --tool-prefix wc_
wirecall integrations list
wirecall integrations install pi --dest ./wirecall-pi --dry-run
```

Add this stdio entry to a compatible client:

```json
{"mcpServers":{"wirecall":{"command":"wirecall","args":["mcp"]}}}
```

MCP exposes a focused subset of the registry. It marks external results as untrusted, caps each call at 100 requests and cannot select a local search backend or output file. For local HTTP, `wirecall mcp --http` prints a loopback URL and temporary Bearer token to stderr. Keep both private. [MCP details](docs/ARCHITECTURE.md#mcp)

[Generated integrations](integrations/) cover Claude Code, Cursor, Hermes, Codex/OpenClaw, and Pi. The [MCP Registry metadata](integrations/mcp-registry/server.json) describes installation from source, not a published package.

The [eight Markdown playbooks](skills/) cover [lead enrichment](skills/lead-enrichment/SKILL.md), [LinkedIn](skills/linkedin-research/SKILL.md), [company research](skills/company-research/SKILL.md), [competitors](skills/competitor-watch/SKILL.md), [buyer signals](skills/buyer-signals/SKILL.md), [meeting prep](skills/meeting-prep/SKILL.md), [job finding](skills/job-finder/SKILL.md) and [web research](skills/web-research/SKILL.md). Read them before using them. They are not background jobs.

## Optional local search

Built-in search needs no local service. The included [Compose file](docker-compose.searxng.yml) runs [SearXNG](https://github.com/searxng/searxng) with JSON enabled on `127.0.0.1:8888`. Use Docker Compose 2.23.1 or newer:

```sh
docker compose -f docker-compose.searxng.yml up -d
WIRECALL_SEARCH_URL=searxng+http://127.0.0.1:8888 wirecall web search "Go memory model"
docker compose -f docker-compose.searxng.yml down
```

The local backend replaces built-in index searches, not all other requests. Its downstream network access and logs are outside Wirecall's verifier. SearXNG is a separate AGPL-3.0-or-later project. Wirecall is [MIT](LICENSE).

## Check before you run

```sh
wirecall sources email verify
wirecall verify --origins
wirecall verify --self
wirecall company enrich stripe.com --dry-run -f table
wirecall web scrape https://example.org --trace-net --timeout 15s --max-requests 5
wirecall commands --json
wirecall schema web search
wirecall help --llm
```

Directed same-site requests fail closed. Each seed allows only its own host (after stripping a leading `www.`) and its subdomains. For example, `docs.example.org` permits `api.docs.example.org`, but neither `example.org` nor `shop.example.org`. [Redirect rules](SECURITY.md#runtime-boundary)

`verify --origins` lists the fixed hosts, not user-selected domains or discovered links. `verify --self` and `verify --repo .` check the current source tree against rules R1–R12 and audit `integrations/` and `skills/`. Neither verifies a compiled binary. `--trace-net` makes real requests. Keep traces private.

[Architecture](docs/ARCHITECTURE.md) · [Sources](docs/SOURCES.md) · [Privacy](PRIVACY.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
