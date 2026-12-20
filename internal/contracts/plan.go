package contracts

import "slices"

// EnginePlan is the --dry-run output: every destination the command could
// contact and what each receives. NetworkRequestsMade is always 0.
type EnginePlan struct {
	Command             string          `json:"command"`
	Targets             []PlannedAction `json:"targets"`
	Notes               []string        `json:"notes,omitempty"` // e.g. "Never sent: message DATA, VRFY, EXPN, AUTH."
	MaxRequests         int             `json:"max_requests"`
	NetworkRequestsMade int             `json:"network_requests_made"`
}

// PlannedAction is one planned DNS, HTTP or SMTP step. Target is a URL, a DNS
// name, or a symbolic host such as "<MX of acme.com>:25".
type PlannedAction struct {
	Kind   string   `json:"kind"`  // dns|http|smtp (EventDNS, EventHTTP, EventSMTP)
	Class  string   `json:"class"` // fixed|directed|discovered|local
	Source string   `json:"source,omitempty"`
	Method string   `json:"method,omitempty"`
	QType  string   `json:"qtype,omitempty"`
	Target string   `json:"target"`
	Sends  []string `json:"sends,omitempty"`
	Note   string   `json:"note,omitempty"`
}

// AddPage records a request to the user's target, not a fixed source.
func (p *EnginePlan) AddPage(method, target, sends string) {
	p.Targets = append(p.Targets, PlannedAction{
		Kind: EventHTTP, Class: ClassDirected, Source: "directed",
		Method: method, Target: target, Sends: []string{sends},
	})
}

// AddSource preserves declaration order, including the local alternative
// immediately before the first eligible public index.
func (p *EnginePlan) AddSource(src SourceSpec) {
	if src.Index && !slices.ContainsFunc(p.Targets, func(a PlannedAction) bool { return a.Class == ClassLocal }) {
		p.AddLocalIndex(src.Sends)
	}
	for _, origin := range src.Origins {
		p.Targets = append(p.Targets, PlannedAction{
			Kind: EventHTTP, Class: ClassFixed, Source: src.ID,
			Method: "GET", Target: origin, Sends: src.Sends,
		})
	}
}

func (p *EnginePlan) AddLocalIndex(sends []string) {
	p.Targets = append(p.Targets, PlannedAction{
		Kind: EventHTTP, Class: ClassLocal, Source: "local", Method: "GET or POST",
		Target: "<WIRECALL_SEARCH_URL, if configured>", Sends: sends,
		Note: "CLI only; replaces public indexes when configured",
	})
}

// RequestPlan is the display-safe plan for one catalog operation (`api run
// --dry-run`). URL excludes the query string, previews redact sensitive
// values, and AuthEnvHint names a variable without exposing its value.
type RequestPlan struct {
	OperationID         string              `json:"operation_id"`
	ProviderID          string              `json:"provider_id"`
	Method              string              `json:"method"`
	Origin              string              `json:"origin"`
	URL                 string              `json:"url"`
	Path                string              `json:"path"`
	QueryPreview        map[string][]string `json:"query_preview,omitempty"`
	HeadersPreview      map[string]string   `json:"headers_preview,omitempty"`
	AuthRequired        bool                `json:"auth_required"`
	AuthType            string              `json:"auth_type"`
	AuthEnvHint         string              `json:"auth_env_hint,omitempty"`
	DataDisclosure      []string            `json:"data_disclosure,omitempty"`
	PageLimit           int                 `json:"page_limit,omitempty"`
	NetworkRequestsMade int                 `json:"network_requests_made"`
}

// ExecutionOptions are caller choices for one catalog operation.
type ExecutionOptions struct {
	DryRun    bool `json:"dry_run"`
	TimeoutMs int  `json:"timeout_ms,omitempty"`
	AllPages  bool `json:"all_pages,omitempty"`
	MaxPages  int  `json:"max_pages,omitempty"`
}
