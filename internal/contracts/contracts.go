// Package contracts holds the frozen v0.2 boundaries shared by the catalog,
// engines, transport, CLI, MCP server and skill auditor. It has no I/O and
// imports only the standard library, so every other package can depend on it.
//
// File map:
//   - manifest.go  read-only free catalog manifests (connectors/providers)
//   - engine.go    Engine, EngineSpec, Input, Env, WebSearcher
//   - net.go       Net: the only way an engine reaches the network
//   - records.go   structured records with field-level provenance
//   - result.go    the schema_version 2.0 EngineResult envelope
//   - plan.go      EnginePlan (--dry-run) and catalog RequestPlan
//   - errors.go    exit codes and ErrorDetail
//   - audit.go     skill auditor findings
package contracts

const (
	// Version identifies the wirecall release.
	Version = "0.3.0"
	// SchemaVersion identifies the JSON wire format independently of the release.
	SchemaVersion = "2.0"
	// ProjectURL is the public home page. It is the only URL literal that may
	// appear in a User-Agent or help text without being an egress origin.
	ProjectURL = "https://github.com/chrisblaschke/wirecall"
)
