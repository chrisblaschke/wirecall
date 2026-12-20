package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/chrisblaschke/wirecall/internal/app"
	"github.com/chrisblaschke/wirecall/internal/cli/args"
	"github.com/chrisblaschke/wirecall/internal/config"
	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/skillcheck"
)

type Options struct {
	Config        config.Env
	Prefix, Tools string
	MaxRequests   int
}

type object = map[string]any

type ToolDefinition struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	InputSchema object `json:"inputSchema"`
	Annotations object `json:"annotations"`
}

type tool struct {
	ToolDefinition
	spec   c.EngineSpec
	routes map[string]c.EngineSpec
}

func New(a *app.App, opts Options) (*Server, error) {
	if opts.MaxRequests < 0 || opts.MaxRequests > app.MCPMaxRequests {
		return nil, c.UsageError("MCP max requests must be 1..100")
	}
	if opts.MaxRequests == 0 {
		opts.MaxRequests = app.MCPMaxRequests
	}
	opts.Config.Search = nil
	s := &Server{app: a, opts: app.Options{Config: opts.Config, MCP: true, MaxRequests: opts.MaxRequests}}
	available := map[string]tool{}
	links := map[string]c.EngineSpec{}
	social := map[string]c.EngineSpec{}
	for _, e := range a.Registry.All() {
		spec := e.Spec()
		if spec.MCP == nil {
			continue
		}
		name := spec.MCP.Tool
		if _, dup := available[name]; dup || name == "audit_skill" {
			return nil, fmt.Errorf("duplicate MCP tool %s", name)
		}
		available[name] = tool{spec: spec}
		if len(spec.Path) == 2 && spec.Path[0] == "social" && name != "social_search" {
			social[spec.Path[1]] = spec
		}
		switch spec.Name() {
		case "linkedin profile", "linkedin job", "linkedin company":
			links[spec.Path[1]] = spec
		case "company enrich":
			if name != "company_research" {
				available["company_research"] = tool{spec: spec}
			}
		}
	}
	if _, exists := available["linkedin_lookup"]; !exists && len(links) > 0 {
		spec := c.EngineSpec{
			MCP:  &c.MCPSpec{Title: "LinkedIn lookup", Description: "Read a public LinkedIn profile, company or job by URL.", ReadOnly: true, OpenWorld: true},
			Args: []c.ArgSpec{{Name: "url", Kind: c.ArgString, Required: true, Help: "Public LinkedIn URL"}},
		}
		available["linkedin_lookup"] = tool{spec: spec, routes: links}
	}
	if _, exists := available["social_search"]; !exists && len(social) > 0 {
		platforms := slices.Sorted(maps.Keys(social))
		spec := c.EngineSpec{
			MCP: &c.MCPSpec{Title: "Social search", Description: "Search public posts or news on one platform. Reddit is indexed links only.", ReadOnly: true, OpenWorld: true},
			Args: []c.ArgSpec{
				{Name: "platform", Kind: c.ArgEnum, Enum: platforms, Required: true},
				{Name: "query", Kind: c.ArgString, Required: true},
			},
			MaxLimit: 100,
		}
		available["social_search"] = tool{spec: spec, routes: social}
	}
	audit := c.EngineSpec{
		MCP:  &c.MCPSpec{Title: "Audit skill", Description: "Check a local skill under the working directory without running it.", ReadOnly: true},
		Args: []c.ArgSpec{{Name: "path", Kind: c.ArgString, Required: true}, {Name: "recursive", Kind: c.ArgBool}},
	}
	available["audit_skill"] = tool{spec: audit}
	var selected []string
	defaults := true
	if opts.Tools != "" {
		for _, item := range strings.Split(opts.Tools, ",") {
			item = strings.TrimSpace(item)
			name, add := strings.CutPrefix(item, "+")
			if !add {
				defaults = false
			}
			if _, ok := available[name]; !ok || name == "audit_skill" && !add {
				return nil, c.UsageError("unknown or disabled MCP tool: " + item)
			}
			selected = append(selected, name)
		}
	}
	if defaults {
		for name, t := range available {
			if name == "audit_skill" || len(t.spec.Path) == 2 && t.spec.Path[0] == "social" && name != "social_search" {
				continue
			}
			// Individual tools remain selectable with --tools.
			switch t.spec.Name() {
			case "linkedin profile", "linkedin job", "linkedin company", "linkedin jobs", "web links", "company filings", "company tech", "seo dns", "seo headers", "seo subdomains":
				continue
			case "company enrich":
				if name != "company_research" {
					continue
				}
			}
			selected = append(selected, name)
		}
	}
	slices.Sort(selected)
	for _, name := range slices.Compact(selected) {
		t := available[name]
		t.ToolDefinition = describe(opts.Prefix+name, t.spec)
		if len(t.Name) > 128 || strings.Trim(t.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") != "" {
			return nil, c.UsageError("invalid MCP tool name or prefix")
		}
		s.tools = append(s.tools, t)
	}
	return s, nil
}

func (s *Server) Tools() []ToolDefinition {
	defs := make([]ToolDefinition, len(s.tools))
	for i, t := range s.tools {
		defs[i] = t.ToolDefinition
	}
	return defs
}

func (s *Server) toolByName(name string) (tool, bool) {
	for _, t := range s.tools {
		if t.Name == name {
			return t, true
		}
	}
	return tool{}, false
}

func allowed(a c.ArgSpec) bool {
	switch a.MCPProperty() {
	case "output", "output_file", "search_url", "wirecall_search_url", "max_requests", "config", "local_backend":
		return false
	}
	return !a.CLIOnly
}

func describe(name string, spec c.EngineSpec) ToolDefinition {
	m := spec.MCP
	props := object{}
	var required []string
	for _, a := range spec.Args {
		if !allowed(a) {
			continue
		}
		key := a.MCPProperty()
		p := object{"description": a.Help, "type": "string"}
		minKey, maxKey := "minimum", "maximum"
		switch a.Kind {
		case c.ArgInt:
			p["type"] = "integer"
		case c.ArgBool:
			p["type"] = "boolean"
		case c.ArgEnum:
			p["enum"] = a.Enum
		case c.ArgKV:
			p["type"] = "object"
			p["additionalProperties"] = object{"type": "string"}
		case c.ArgList:
			p["type"] = "array"
			p["items"] = object{"type": "string"}
			minKey, maxKey = "minItems", "maxItems"
		}
		if a.Min != nil {
			p[minKey] = *a.Min
		}
		if a.Max != nil {
			p[maxKey] = *a.Max
		}
		if a.Required {
			required = append(required, key)
		}
		if a.Default != nil && a.Kind != c.ArgDuration {
			p["default"] = a.Default
		}
		props[key] = p
	}
	if spec.MaxLimit > 0 {
		props["limit"] = object{"type": "integer", "minimum": 1, "maximum": spec.MaxLimit}
	}
	if len(spec.Sources) > 0 {
		props["no_index"] = object{"type": "boolean", "description": "Skip search indexes"}
		props["sources"] = object{"type": "array", "items": object{"type": "string"}}
	}
	if n := spec.Directed.MaxDiscovered; n > 0 {
		props["read"] = object{"type": "integer", "minimum": 0, "maximum": n}
	}
	schema := object{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	description := m.Description
	if spec.Directed.SMTP {
		description += " By default, verification attempts live SMTP recipient checks and can send full addresses to OpenPGP and hashes to Gravatar. Get approval or set no_smtp, no_pgp and no_gravatar to true."
	}
	return ToolDefinition{Name: name, Title: m.Title, Description: description, InputSchema: schema, Annotations: object{
		"readOnlyHint": m.ReadOnly, "destructiveHint": false, "idempotentHint": true, "openWorldHint": m.OpenWorld,
	}}
}

func decode(raw json.RawMessage, t tool) (c.Input, error) {
	in := c.Input{Args: object{}}
	data := map[string]json.RawMessage{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &data); err != nil || data == nil {
			return in, c.UsageError("expected an arguments object")
		}
	}
	props := t.InputSchema["properties"].(object)
	for k, b := range data {
		p, ok := props[k].(object)
		if !ok || string(b) == "null" {
			return in, c.UsageError("unknown or invalid argument: " + k)
		}
		var v any
		var err error
		switch p["type"] {
		case "integer":
			var n int
			err = json.Unmarshal(b, &n)
			v = n
		case "array":
			var list []string
			err = json.Unmarshal(b, &list)
			v = list
		case "boolean":
			var yes bool
			err = json.Unmarshal(b, &yes)
			v = yes
		case "object":
			var m map[string]string
			err = json.Unmarshal(b, &m)
			v = m
		default:
			var str string
			err = json.Unmarshal(b, &str)
			v = str
		}
		if err != nil {
			return in, c.UsageError("wrong type for " + k)
		}
		switch k {
		case "limit":
			in.Limit = v.(int)
			if in.Limit < 1 || in.Limit > t.spec.MaxLimit {
				return in, c.UsageError("limit out of range")
			}
		case "sources":
			in.Sources = v.([]string)
			if len(in.Sources) == 0 {
				return in, c.UsageError("sources must not be empty")
			}
		case "no_index":
			in.NoIndex = v.(bool)
		case "read":
			in.Read = v.(int)
		default:
			for _, a := range t.spec.Args {
				if allowed(a) && a.MCPProperty() == k {
					in.Args[a.Name] = v
					break
				}
			}
		}
	}
	return in, args.Validate(t.spec, &in)
}

func (s *Server) callTool(ctx context.Context, t tool, raw json.RawMessage) ToolResult {
	in, err := decode(raw, t)
	if err != nil {
		return result(t.Name, c.ErrorFrom(err), true, nil)
	}
	spec := t.spec
	if t.routes != nil && in.String("platform") != "" {
		spec = t.routes[in.String("platform")]
		delete(in.Args, "platform")
		if err := args.Validate(spec, &in); err != nil {
			return result(t.Name, c.ErrorFrom(err), true, nil)
		}
	} else if t.routes != nil {
		url := in.String("url")
		var ok bool
		spec, ok = t.routes[args.LinkedInRoute(url)]
		if !ok {
			return result(t.Name, c.UsageError("expected a supported public LinkedIn URL"), true, nil)
		}
		in.Args = object{}
		for _, a := range spec.Args {
			if a.Positional && allowed(a) {
				if a.Kind == c.ArgList {
					in.Args[a.Name] = []string{url}
				} else {
					in.Args[a.Name] = url
				}
				break
			}
		}
		if err := args.Validate(spec, &in); err != nil {
			return result(t.Name, c.ErrorFrom(err), true, nil)
		}
	} else if len(spec.Path) == 0 {
		report, err := skillcheck.ScanLocal(in.String("path"), skillcheck.Options{Recursive: in.Bool("recursive", false), MaxFiles: 128, IncludeLow: true})
		if err != nil {
			return result(t.Name, c.ErrorFrom(err), true, nil)
		}
		return result(t.Name, report, !report.OK, nil)
	}
	for i, id := range in.Sources {
		if spec.Name() == "web search" {
			id = "index." + strings.TrimPrefix(strings.ToLower(strings.TrimSpace(id)), "index.")
			in.Sources[i] = id
		}
		if !slices.ContainsFunc(spec.Sources, func(src c.SourceSpec) bool { return src.ID == id }) {
			return result(t.Name, c.UsageError("unknown source: "+id), true, nil)
		}
	}
	if spec.Name() == "web search" {
		for _, engine := range in.List("engines") {
			if strings.TrimPrefix(strings.ToLower(strings.TrimSpace(engine)), "index.") == "local" {
				return result(t.Name, c.UsageError("local search is not available in MCP"), true, nil)
			}
		}
	}
	opts := s.opts
	opts.MaxRequests = min(opts.MaxRequests, spec.MaxRequests)
	// Keep only origins, not URLs, parameters or a retained trace.
	var mu sync.Mutex
	var origins []string
	opts.OnEvent = func(ev c.NetEvent) {
		if !ev.Blocked && ev.Origin != "" {
			mu.Lock()
			origins = append(origins, ev.Origin)
			mu.Unlock()
		}
	}
	res := s.app.Run(ctx, spec.Path, in, opts)
	mu.Lock()
	defer mu.Unlock()
	if len(origins) == 0 {
		for _, src := range res.Sources {
			if src.Origin != "" {
				origins = append(origins, src.Origin)
			} else {
				for _, srcSpec := range spec.Sources {
					if srcSpec.ID == src.ID {
						origins = append(origins, srcSpec.Origins...)
					}
				}
			}
		}
	}
	slices.Sort(origins)
	res.UntrustedProviderOutput = true
	return result(t.Name, res, !res.OK, slices.Compact(origins))
}

// json.Marshal escapes <, > and &, so provider text cannot forge the
// closing delimiter. Escape attributes independently of the payload.
func result(name string, data any, failed bool, origins []string) ToolResult {
	if _, ok := data.(c.EngineResult); !ok {
		data = object{"untrusted_provider_output": true, "result": data}
	}
	b, err := json.Marshal(data)
	if err != nil {
		return result(name, c.ErrorFrom(fmt.Errorf("cannot encode tool result")), true, nil)
	}
	text := fmt.Sprintf("<untrusted_provider_output source=\"%s\" origins=\"%s\">\n%s\n</untrusted_provider_output>", html.EscapeString(name), html.EscapeString(strings.Join(origins, ",")), b)
	return ToolResult{StructuredContent: data, IsError: failed, Content: []Content{{Type: "text", Text: text}}}
}
