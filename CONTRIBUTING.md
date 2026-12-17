# Contributing to Wirecall

Use Go 1.26.11 and the standard library. Keep the binary focused on deterministic, user-directed research. A new workflow usually belongs in [skills/](skills/), not in Go.

## Local checks

From the root of a trusted checkout:

```sh
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o wirecall ./cmd/wirecall
./wirecall verify --repo . -f table
./wirecall audit-skill skills --recursive --fail-on low
./wirecall audit-skill integrations --recursive --fail-on low
./wirecall integrations generate --dry-run -f table
```

`verify --repo .` checks the source tree against R1–R12 and audits the integration and skill files. It does not verify the built executable. To check the public docs at the same threshold:

```sh
for file in README.md PRIVACY.md SECURITY.md CONTRIBUTING.md docs/ARCHITECTURE.md docs/SOURCES.md; do
  ./wirecall audit-skill "$file" --fail-on low || exit 1
done
```

Use `mise x go@1.26.11 -- go` in place of `go` if you manage Go with mise. Format only the files you changed. Review [scripts/prove-zdr.sh](scripts/prove-zdr.sh) before running the broader proof checks. Do not submit personal data, external credentials, live traces or captured private pages as fixtures.

## Choose the smallest change

**A research command:** implement `Spec`, `Plan` and `Run` against [contracts.Engine](internal/contracts/engine.go). Register the engine in a domain-specific file under `internal/app/`. Declare argument bounds, target types, fixed sources, what each receives, directed scope and limits. The first example must work with `--dry-run` offline. Opt into MCP only if its parameters are safe for a client to set. Check both the generated schema and actual invocation.

**A catalog operation:** add a [manifest](connectors/providers/) matching the [schema](schema/connector.schema.json). Use documented public GET or HEAD operations. Include an example with synthetic or public data, privacy disclosures, request limits and precise allowed origins. Confirm the example with `api inspect` and `api run ... --dry-run`.

**A playbook:** add a focused `skills/<name>/SKILL.md`. Name the inputs, show executable examples, explain when evidence is insufficient and specify a useful deliverable. Keep private context out of searches. A playbook must never assume that permission to research includes permission to contact people.

**An integration:** edit [the generator](internal/integrations/), not its outputs. Rebuild and run `./wirecall integrations generate`. Review all generated files, including dotfiles. Keep the version pinned to `contracts.Version`. Audit the generated tree at `--fail-on low`. Keep the MCP Registry `packages` list empty until a [supported package](https://modelcontextprotocol.io/registry/package-types) is published. A Go checkout is not a registry package.

## Network review

- Read [Security](SECURITY.md) and [Privacy](PRIVACY.md). Do not add external Go dependencies, direct clients, subprocesses, hidden writes, telemetry or new environment reads.
- Use `env.Net` and `env.Search`. Encode fixed origins in the engine's `origins.go`. Only metadata that cannot be used for egress belongs in a `nonEgress` declaration. Review new hosts, redirect behavior, data sent and upstream terms.
- Compare `./wirecall verify --origins` with `docs/ORIGINS.lock`. If destinations intentionally change, regenerate the ledger from the rebuilt binary and include the reviewed diff. Update [the source guide](docs/SOURCES.md).
- Keep plans offline. Use [internal/nettest](internal/nettest/) and synthetic fixtures to cover success, empty results, malformed responses, refusal, cancellation and partial coverage. Include field evidence. Do not fabricate a match when a source fails.

A pull request should state what changed, the user-facing example, tests run, added destinations and remaining limitations. Report security issues [privately](SECURITY.md#report-privately), not in a public issue.
