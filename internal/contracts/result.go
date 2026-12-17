package contracts

// EngineResult is the schema_version 2.0 envelope every research command and
// MCP tool returns. Items hold records from records.go (or SearchHit, or raw
// catalog JSON for `api run`). Network results always set
// UntrustedProviderOutput.
type EngineResult struct {
	SchemaVersion           string         `json:"schema_version"`
	Command                 string         `json:"command"`
	OK                      bool           `json:"ok"`
	Partial                 bool           `json:"partial"`
	Query                   map[string]any `json:"query,omitempty"`
	Count                   int            `json:"count"`
	Items                   []any          `json:"items"`
	Sources                 []SourceStatus `json:"sources,omitempty"`
	Warnings                []string       `json:"warnings"`
	UntrustedProviderOutput bool           `json:"untrusted_provider_output"`
	Network                 NetworkSummary `json:"network"`
	Error                   *ErrorDetail   `json:"error"`
	DurationMs              int64          `json:"duration_ms"`
}

// Source statuses.
const (
	SourceOK      = "ok"
	SourceEmpty   = "empty"
	SourceSkipped = "skipped"
	SourceFailed  = "failed"
	SourceBlocked = "blocked"
)

// SourceStatus reports what each source contributed, so coverage is honest.
type SourceStatus struct {
	ID     string `json:"id"`
	Origin string `json:"origin,omitempty"`
	Status string `json:"status"`
	Items  int    `json:"items,omitempty"`
	Ms     int64  `json:"ms,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// NetworkSummary counts what the session sent. Trace is filled only with
// --trace-net (and always on stderr in that mode).
type NetworkSummary struct {
	HTTP    int        `json:"http"`
	DNS     int        `json:"dns"`
	SMTP    int        `json:"smtp"`
	BytesIn int64      `json:"bytes_in"`
	Trace   []NetEvent `json:"trace,omitempty"`
}

// NewResult starts an OK envelope with empty (non-nil) slices.
func NewResult(command string) EngineResult {
	return EngineResult{SchemaVersion: SchemaVersion, Command: command, OK: true, Items: []any{}, Warnings: []string{}}
}

// Add appends items and keeps Count in sync.
func (r *EngineResult) Add(items ...any) {
	r.Items = append(r.Items, items...)
	r.Count = len(r.Items)
}

// Warn records a warning; partial marks the result incomplete.
func (r *EngineResult) Warn(msg string, partial bool) {
	r.Warnings = append(r.Warnings, msg)
	r.Partial = r.Partial || partial
}

// Fail sets Error from err (see ErrorFrom) and clears OK. Items already
// collected are kept.
func (r *EngineResult) Fail(err error) {
	if d := ErrorFrom(err); d != nil {
		r.Error = d
		r.OK = false
	}
}

// Source appends a SourceStatus.
func (r *EngineResult) Source(s SourceStatus) { r.Sources = append(r.Sources, s) }

// ExitCode is the process exit code for this result.
func (r EngineResult) ExitCode() int {
	if r.Error != nil {
		return r.Error.ExitCode
	}
	return ExitOK
}
