package contracts

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Engine is one research command (e.g. "linkedin profile"). Engines live
// under internal/engines/** and import neither os, net, config nor transport
// (rule R10): the network arrives through Env.Net.
type Engine interface {
	Spec() EngineSpec
	// Plan is pure: no I/O. It feeds --dry-run and must report every
	// destination Run could contact.
	Plan(in Input) (EnginePlan, error)
	// Run never panics. Failures go in EngineResult.Error; partial data sets
	// Partial and a warning. app.Run fills SchemaVersion, Command, Network
	// and DurationMs, so engines may leave them zero.
	Run(ctx context.Context, in Input, env Env) EngineResult
}

// EngineSpec drives CLI flags, help, MCP schemas, --dry-run, `sources` and
// `verify --origins`, so they cannot drift apart.
type EngineSpec struct {
	Path        []string     `json:"path"` // {"linkedin","profile"}
	Summary     string       `json:"summary"`
	Description string       `json:"description,omitempty"`
	Args        []ArgSpec    `json:"args,omitempty"`
	Sources     []SourceSpec `json:"sources,omitempty"` // fixed sources and what each receives
	Directed    DirectedSpec `json:"directed"`
	MCP         *MCPSpec     `json:"mcp,omitempty"` // nil: CLI only
	ItemType    string       `json:"item_type"`     // one of the ItemType* constants
	// DefaultLimit and MaxLimit bound -n; zero means the command has no limit.
	DefaultLimit int `json:"default_limit,omitempty"`
	MaxLimit     int `json:"max_limit,omitempty"`
	// MaxRequests is the default --max-requests for this command; 0 means
	// the command is local only (api search, sources) and gets no session.
	MaxRequests int `json:"max_requests"`
	// TimeoutSec is the default --timeout; zero means 60s.
	TimeoutSec int `json:"timeout_sec,omitempty"`
	// Examples[0] must succeed offline with --dry-run (prove-zdr check 4).
	Examples []Example `json:"examples"`
}

// Name is the space-joined command path, used as EngineResult.Command.
func (s EngineSpec) Name() string { return strings.Join(s.Path, " ") }

// Item types for EngineSpec.ItemType.
const (
	ItemPerson     = "person"
	ItemCompany    = "company"
	ItemJob        = "job"
	ItemPage       = "page"
	ItemHit        = "hit"
	ItemEmailCheck = "email_check"
	ItemEmail      = "email_candidate"
	ItemPost       = "post"
	ItemFinding    = "finding"
	ItemRecord     = "record"
)

// Validate checks a spec at registration time so mistakes fail loudly.
func (s EngineSpec) Validate() error {
	if len(s.Path) == 0 || slices.Contains(s.Path, "") {
		return errors.New("engine spec: empty path")
	}
	name := s.Name()
	if strings.TrimSpace(s.Summary) == "" || s.ItemType == "" {
		return fmt.Errorf("engine %q: summary and item_type are required", name)
	}
	if s.MaxRequests < 0 {
		return fmt.Errorf("engine %q: max_requests must not be negative", name)
	}
	if s.DefaultLimit < 0 || s.MaxLimit < s.DefaultLimit {
		return fmt.Errorf("engine %q: need 0 <= default_limit <= max_limit", name)
	}
	if len(s.Examples) == 0 {
		return fmt.Errorf("engine %q: at least one example is required", name)
	}
	seen := map[string]bool{}
	for _, a := range s.Args {
		if a.Name == "" || seen[a.Name] || strings.ContainsAny(a.Name, " _") {
			return fmt.Errorf("engine %q: arg names must be unique kebab-case, got %q", name, a.Name)
		}
		seen[a.Name] = true
		if a.Kind == ArgEnum && len(a.Enum) == 0 {
			return fmt.Errorf("engine %q: enum arg %q has no values", name, a.Name)
		}
	}
	for _, src := range s.Sources {
		if src.ID == "" || len(src.Origins) == 0 || len(src.Sends) == 0 {
			return fmt.Errorf("engine %q: source needs id, origins and sends", name)
		}
		for _, o := range src.Origins {
			if !ValidFixedOrigin(o) {
				return fmt.Errorf("engine %q: source %q has invalid origin %q", name, src.ID, o)
			}
		}
	}
	if s.MCP != nil && (s.MCP.Tool == "" || s.MCP.Description == "") {
		return fmt.Errorf("engine %q: MCP tool needs a name and description", name)
	}
	return nil
}

// ValidFixedOrigin accepts "https://host" (no port, path or userinfo) or a
// multi-tenant wildcard "https://*.suffix" whose suffix has at least two labels.
func ValidFixedOrigin(o string) bool {
	host, ok := strings.CutPrefix(o, "https://")
	host = strings.TrimPrefix(host, "*.")
	return ok && strings.Contains(host, ".") && host == strings.ToLower(host) && ValidHostname(host)
}

// ValidHostname checks the ASCII label grammar shared by fixed origins,
// provider manifests and catalog plans. Each applies its own port and scope rules.
func ValidHostname(host string) bool {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
	for label := range strings.SplitSeq(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, alphabet) != "" {
			return false
		}
	}
	return host != ""
}

// ArgKind fixes how the CLI parses an argument and how it arrives in
// Input.Args: String/Enum -> string, Int -> int, Bool -> bool, List ->
// []string, Duration -> time.Duration, KV -> map[string]string.
type ArgKind string

const (
	ArgString   ArgKind = "string"
	ArgInt      ArgKind = "int"
	ArgBool     ArgKind = "bool"
	ArgEnum     ArgKind = "enum"
	ArgList     ArgKind = "list"     // repeated flag or comma list
	ArgDuration ArgKind = "duration" // "24h", "7d", "week"
	ArgKV       ArgKind = "kv"       // repeated name=value
)

// TargetKind marks arguments whose values become directed destinations. The
// session derives its seed hosts only from these arguments.
type TargetKind string

const (
	TargetNone   TargetKind = ""
	TargetURL    TargetKind = "url"
	TargetDomain TargetKind = "domain"
	TargetEmail  TargetKind = "email" // the domain part is the seed
	TargetHost   TargetKind = "host"
)

// ArgSpec describes one argument. Name is kebab-case and is the CLI flag
// name (--name); the MCP property is Name with '-' replaced by '_'.
type ArgSpec struct {
	Name       string     `json:"name"`
	Short      string     `json:"short,omitempty"`
	Help       string     `json:"help"`
	Kind       ArgKind    `json:"kind"`
	Positional bool       `json:"positional,omitempty"`
	Variadic   bool       `json:"variadic,omitempty"`
	Required   bool       `json:"required,omitempty"`
	Enum       []string   `json:"enum,omitempty"`
	Default    any        `json:"default,omitempty"`
	Min        *int       `json:"min,omitempty"`
	Max        *int       `json:"max,omitempty"`      // Int value bound, or List length bound
	Target     TargetKind `json:"target,omitempty"`   // marks user-directed input
	CLIOnly    bool       `json:"cli_only,omitempty"` // omitted from the MCP schema
	MCPName    string     `json:"mcp_name,omitempty"` // override, e.g. "urls" for a variadic "url"
}

// MCPProperty is the MCP input property name for the argument.
func (a ArgSpec) MCPProperty() string {
	if a.MCPName != "" {
		return a.MCPName
	}
	return strings.ReplaceAll(a.Name, "-", "_")
}

// SourceSpec is a fixed data source. Origins are exact "https://host" or
// "https://*.suffix" (multi-tenant ATS only). Sends lists in plain words what
// the source receives, e.g. "your search query", "SHA-256 of the email".
type SourceSpec struct {
	ID      string   `json:"id"` // "linkedin.profile", "index.ddg"
	Origins []string `json:"origins"`
	Sends   []string `json:"sends"`
	Default bool     `json:"default,omitempty"` // used unless --sources narrows the set
	Index   bool     `json:"index,omitempty"`   // a web search engine; skipped by --no-index
	Note    string   `json:"note,omitempty"`
}

// ScopePolicy bounds directed requests derived from Target arguments.
type ScopePolicy string

const (
	ScopeNone     ScopePolicy = ""          // the command contacts no user target
	ScopeSeedOnly ScopePolicy = "seed_only" // exactly the seed hosts
	ScopeSameSite ScopePolicy = "same_site" // seed host plus its subdomains, www. stripped
)

// DirectedSpec declares what the session may do with user targets.
type DirectedSpec struct {
	Scope         ScopePolicy `json:"scope,omitempty"`
	AllowHTTP     bool        `json:"allow_http,omitempty"` // plain http:80 to seeds
	DNS           bool        `json:"dns,omitempty"`
	SMTP          bool        `json:"smtp,omitempty"`
	MaxPages      int         `json:"max_pages,omitempty"`
	MaxDiscovered int         `json:"max_discovered,omitempty"` // URLs read from fixed-source responses
}

// MCPSpec exposes the engine as an MCP tool. destructiveHint is always false
// and idempotentHint always true.
type MCPSpec struct {
	Tool        string `json:"tool"`
	Title       string `json:"title"`
	Description string `json:"description"`
	ReadOnly    bool   `json:"read_only"`
	OpenWorld   bool   `json:"open_world"`
}

// Example is a runnable command line with its arguments.
type Example struct {
	Title string         `json:"title"`
	CLI   string         `json:"cli"`  // "wirecall company enrich stripe.com"
	Args  map[string]any `json:"args"` // same input as Input.Args, for MCP docs and tests
}

// Input is a parsed, validated invocation. Args keys are ArgSpec.Name and
// values use the normalized types documented on ArgKind (JSON numbers and
// []any are tolerated by the accessors).
type Input struct {
	Args    map[string]any `json:"args"`
	Limit   int            `json:"limit,omitempty"`
	Sources []string       `json:"sources,omitempty"` // --sources; empty means each source's Default
	NoIndex bool           `json:"no_index,omitempty"`
	Read    int            `json:"read,omitempty"` // --read N / --deep: discovered URLs allowed
}

// String returns a string argument or "".
func (in Input) String(name string) string {
	s, _ := in.Args[name].(string)
	return s
}

// Int returns an integer argument or def.
func (in Input) Int(name string, def int) int {
	switch v := in.Args[name].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// Bool returns a boolean argument or def.
func (in Input) Bool(name string, def bool) bool {
	if v, ok := in.Args[name].(bool); ok {
		return v
	}
	return def
}

// List returns a list argument. A single string becomes a one-element list.
func (in Input) List(name string) []string {
	switch v := in.Args[name].(type) {
	case []string:
		return v
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// Duration returns a duration argument or def.
func (in Input) Duration(name string, def time.Duration) time.Duration {
	switch v := in.Args[name].(type) {
	case time.Duration:
		return v
	case string:
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

// KV returns a name=value argument.
func (in Input) KV(name string) map[string]string {
	switch v := in.Args[name].(type) {
	case map[string]string:
		return v
	case map[string]any:
		out := make(map[string]string, len(v))
		for k, x := range v {
			if s, ok := x.(string); ok {
				out[k] = s
			}
		}
		return out
	}
	return nil
}

// UseSource reports whether src runs for this input: --sources wins, else
// the source's Default, and --no-index drops index sources.
func (in Input) UseSource(src SourceSpec) bool {
	if in.NoIndex && src.Index {
		return false
	}
	if len(in.Sources) > 0 {
		return slices.Contains(in.Sources, src.ID)
	}
	return src.Default
}

// Env is everything an engine may touch at run time.
type Env struct {
	Net    Net
	Search WebSearcher      // nil when --no-index or no searcher is wired
	Now    func() time.Time // nil means time.Now
}

// Time returns the current time from Now or the wall clock.
func (e Env) Time() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Parallel runs fn once per index with at most limit workers. Callers
// write to independent result slots, then combine them in input order.
// The next free worker takes the next index even if an earlier one stalls.
func Parallel(n, limit int, fn func(int)) {
	if n <= 1 || limit <= 1 {
		for i := range n {
			fn(i)
		}
		return
	}
	var wg sync.WaitGroup
	var next atomic.Int64
	for range min(n, limit) {
		wg.Go(func() {
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				fn(i)
			}
		})
	}
	wg.Wait()
}

// WebSearcher fans a query out to web search engines (or the configured
// WIRECALL_SEARCH_URL backend) and returns fused, deduplicated hits.
// Implemented over Net by internal/engines/websearch.
type WebSearcher interface {
	Search(ctx context.Context, q SearchQuery) ([]SearchHit, error)
	SearchDetailed(ctx context.Context, q SearchQuery) (SearchReport, error)
}

// SearchReport pairs fused search hits with per-engine source statuses and
// warnings so callers surface partial search-engine failures honestly.
type SearchReport struct {
	Hits     []SearchHit    `json:"hits,omitempty"`
	Sources  []SourceStatus `json:"sources,omitempty"`
	Warnings []string       `json:"warnings,omitempty"`
}

// Record appends per-engine source statuses and warnings to r, marking r
// partial whenever any search engine failed or was blocked.
func (sr SearchReport) Record(r *EngineResult) {
	if r == nil {
		return
	}
	r.Sources = append(r.Sources, sr.Sources...)
	r.Warnings = append(r.Warnings, sr.Warnings...)
	r.Partial = r.Partial || len(sr.Warnings) > 0
}

// IndexName normalizes either a source ID ("index.ddg") or an engine name.
func IndexName(id string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(id)), "index.")
}

// SearchQuery is one web search. Engines empty means the default set.
type SearchQuery struct {
	Query     string   `json:"query"`
	Engines   []string `json:"engines,omitempty"` // ddg, mojeek, brave, yahoo, wikipedia, local
	Site      string   `json:"site,omitempty"`
	TimeRange string   `json:"time_range,omitempty"` // day|week|month|year
	Region    string   `json:"region,omitempty"`     // us-en
	Limit     int      `json:"limit,omitempty"`
}

// SearchHit is one fused search result; it is also the `web search` item.
type SearchHit struct {
	Title     string   `json:"title"`
	URL       string   `json:"url"`
	Snippet   string   `json:"snippet,omitempty"`
	Engine    string   `json:"engine"`            // best-ranked engine
	Engines   []string `json:"engines,omitempty"` // every engine that returned it
	Rank      int      `json:"rank"`              // 1-based after fusion
	Score     float64  `json:"score,omitempty"`   // RRF score
	Published string   `json:"published,omitempty"`
	Excerpt   string   `json:"excerpt,omitempty"` // filled by --read
}
