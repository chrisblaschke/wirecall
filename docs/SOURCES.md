# Sources and disclosures

Start with the binary you are running. The registry and embedded manifests determine availability.

```sh
wirecall sources -f table
wirecall sources linkedin profile --json
wirecall schema web search
wirecall verify --origins
wirecall api providers -f table
wirecall api inspect wikipedia.summary
```

`sources` shows possible recipients, not a log of completed requests. `verify --origins` prints the deduplicated [fixed-origin ledger](ORIGINS.lock) in sorted order. Tenant patterns such as `https://*.recruitee.com` represent multiple boards. User-selected URLs, redirected sites, mail exchangers, resolvers and discovered links cannot be enumerated in that file. Use `--dry-run` before a request and `--trace-net` to observe a real run.

## Research engines

Direct public `linkedin` requests use a standard desktop Chrome `User-Agent` with no cookies or `Referer`. Wirecall immediately stops direct LinkedIn requests on HTTP 429 or 999. It does not bypass sign-in walls or challenges.

When you pass multiple targets to one `linkedin profile` or `linkedin company` command, Wirecall checks them in order. If LinkedIn refuses a request, Wirecall keeps earlier results and skips the remaining targets. It can still consult selected indirect sources for the refused target unless you pass `--no-fallback`.

| Command | Potential sources and inputs | Interpretation |
|---|---|---|
| `linkedin profile`, `company`, `search`, `job`, `jobs` | LinkedIn public pages and guest jobs, Wikidata and web indexes. Slugs, job IDs, company domains, names, keywords and filters. | Sign-in walls, challenges and stale snippets are common. Guest search is not a complete jobs feed. |
| `people find`, `enrich` | GitHub, OpenAlex, ORCID, Wikidata, Keybase, Gravatar, LinkedIn, company sites, personal sites and indexes. Names, affiliations, profile identifiers and sometimes address hashes. | Match accounts by corroborating links, not by name alone. `--deep` expands the set of pages read. |
| `email find`, `verify` | Company pages, search indexes, OpenPGP (full address), Gravatar (SHA-256), DNS and live SMTP recipient checks by default. | A pattern is inferred. A published string is not proof of ownership. Catch-all servers, anti-abuse policies and blocked port 25 can prevent verification. [Disclosure controls](../PRIVACY.md#who-can-see-what). |
| `company enrich`, `tech` | Company pages, DNS, Wikidata, GitHub, Wayback, public boards and selected registries. Domains, page paths, company names and public identifiers. | A detected technology is evidence about a public page or record, not an internal inventory. |
| `company jobs` | Greenhouse, Lever, Ashby, Workable, SmartRecruiters, Recruitee and Workday boards. Board slugs and public careers URLs. Optional LinkedIn and HN searches. | Verify listings at their application URLs. Autodetection and keyword filtering can omit relevant jobs. |
| `company filings` | SEC EDGAR for US filings and facts, GLEIF for legal entity records. Tickers, CIKs, LEIs or legal names. | SEC requires a real contact in `SEC_EDGAR_USER_AGENT`. A GLEIF record is not a financial filing. |
| `web search` | Bing, DuckDuckGo, Wikipedia and optional news search. Query, site, time and region filters. | Rank fusion merges overlapping results. Some indexes may refuse requests. `--read N` also visits result pages. |
| `web scrape`, `links`, `map` | Requested public sites, supported document rewrites, robots files, sitemaps and in-scope pages. | HTML is parsed without a JavaScript runtime. Respect site terms and crawl rules. |
| `social hn`, `news`, `youtube`, `bluesky` | HN Algolia and Firebase, Google News RSS, GDELT, YouTube and Bluesky. Search terms, timestamps, public IDs and filters. | Availability depends on current public access. Deduplicate syndicated headlines. |
| `social reddit` | Search indexes receive a Reddit-restricted query. | Indexed references only. Reddit [announced the end of anonymous JSON endpoints in May 2026](https://reddit.com/r/modnews/comments/1tq9vxo/protecting_communities_from_scrapers_and_platform). |
| `seo audit`, `seo headers`, `seo dns`, `seo subdomains` | Public pages, TLS metadata, DNS records, Certificate Transparency logs (crt.sh, Certspotter), Wayback CDX, optional Google, Cloudflare or Quad9 DNS-over-HTTPS. | Certificate logs and archives show historical names. Even a current DNS record does not prove a site is online. |

## Public API catalog

`api search`, `inspect`, `providers` and `browse` use the embedded [manifests](../connectors/providers/) offline. `api run` sends parameters only to the selected operation. Use the operation's `privacy.data_sent`, required inputs, declared origin and examples to decide whether to proceed.

```sh
wirecall api search "repository"
wirecall api inspect github.repo --json
wirecall api run github.repo --arg owner=golang --arg repo=go --dry-run
```

The catalog includes public software, science, jobs, finance, weather and reference data. Free access does not imply unlimited requests, guaranteed availability or unrestricted redistribution. Follow each source's terms and attribution requirements.

## Source selection

`--sources` accepts comma-separated source IDs where supported. `--no-index` turns off search-index fallbacks, not direct reads. These are research controls, not a network firewall. Review the command's plan for directed requests and other steps that still run.

For CLI searches, `WIRECALL_SEARCH_URL` can replace public index calls with a compatible JSON search backend on loopback, such as [SearXNG](../README.md#optional-local-search). The backend decides where to forward queries. Wirecall cannot report the backend's downstream requests. MCP does not use this setting.

For decisions based on coverage, check `partial`, `warnings` and each entry in `sources`. Distinguish an empty response from a skipped, failed or blocked source. Preserve per-field `evidence` and the original URLs when exporting results.
