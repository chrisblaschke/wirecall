package company

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
)

type Engine struct{ Kind string }

var modules = []string{"overview", "social", "tech", "dns", "jobs", "filings", "people", "history"}

func (e Engine) Spec() c.EngineSpec {
	s := c.EngineSpec{Path: []string{"company", e.Kind}, ItemType: c.ItemCompany, MaxRequests: 32, Directed: c.DirectedSpec{Scope: c.ScopeSameSite, MaxPages: 6}}
	arg := c.ArgSpec{Name: "company", Help: "Company name or domain", Positional: true, Kind: c.ArgString, Required: true, Target: c.TargetDomain}
	sample := "stripe.com"
	switch e.Kind {
	case "enrich":
		s.Summary = "Combine public company, brand, mail and hiring information"
		s.Sources = append(s.Sources, source("wikidata", "company name or domain and entity ID", wiki), source("github", "published GitHub organization", github), source("wayback", "homepage URL", archive))
		s.Sources = append(s.Sources, registries...)
		s.Sources = append(s.Sources, boards...)
		s.Directed.DNS = true
		s.Args = []c.ArgSpec{{Name: "include", Help: "Modules: " + strings.Join(modules, ","), Kind: c.ArgList, Default: modules[:5]}}
	case "jobs":
		s.Summary = "Find public openings on applicant tracking systems"
		s.ItemType = c.ItemJob
		s.DefaultLimit = 25
		s.MaxLimit = 500
		ats := []string{"auto"}
		for _, b := range boards {
			ats = append(ats, b.ID)
		}
		s.Sources = append(s.Sources, boards...)
		s.Sources = append(s.Sources, source("linkedin", "company, role and location", linkedin), source("hn", "company name and role", hn))
		s.Args = []c.ArgSpec{
			{Name: "ats", Help: "Board type or auto detection", Kind: c.ArgEnum, Enum: ats, Default: "auto"},
			{Name: "query", Help: "Filter by text", Kind: c.ArgString}, {Name: "location", Help: "Filter by location", Kind: c.ArgString},
			{Name: "linkedin", Help: "Include LinkedIn guest jobs", Kind: c.ArgBool}, {Name: "hn", Help: "Include HN hiring posts", Kind: c.ArgBool}}
	case "tech":
		s.Summary = "Identify public product integrations on a company website"
		s.ItemType = c.ItemRecord
		s.Directed.DNS = true
		arg.Name = "url"
		arg.Target = c.TargetURL
		arg.Help = "Website URL or domain"
		s.Args = []c.ArgSpec{{Name: "pages", Kind: c.ArgInt, Help: "Maximum public pages", Default: 5, Min: new(1), Max: new(5)}}
	case "filings":
		s.Summary = "Read SEC EDGAR filings or GLEIF legal entity records"
		s.ItemType = c.ItemRecord
		s.Sources = registries
		s.DefaultLimit = 20
		s.MaxLimit = 500
		arg.Name = "query"
		arg.Help = "Ticker, CIK, legal name or LEI"
		arg.Target = c.TargetNone
		sample = "AAPL"
		s.Directed = c.DirectedSpec{}
		s.Args = []c.ArgSpec{{Name: "registry", Kind: c.ArgEnum, Help: "Registry to query", Enum: []string{"sec", "gleif"}},
			{Name: "forms", Kind: c.ArgList, Help: "SEC form types, e.g. 10-K,10-Q,8-K"}, {Name: "facts", Kind: c.ArgBool, Help: "Include SEC company facts on the first record"}}
	}
	s.Args = append([]c.ArgSpec{arg}, s.Args...)
	s.Examples = []c.Example{{Title: s.Summary, CLI: "wirecall " + s.Name() + " " + sample, Args: map[string]any{arg.Name: sample}}}
	s.MCP = &c.MCPSpec{Tool: "company_" + e.Kind, Title: s.Name(), Description: s.Summary, ReadOnly: true, OpenWorld: true}
	return s
}
func companyURL(raw string) *url.URL {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || strings.HasPrefix(u.Host, "*.") || !c.ValidFixedOrigin("https://"+strings.ToLower(u.Host)) {
		return nil
	}
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u
}

func includes(in c.Input, k string) bool {
	list := in.List("include")
	if len(list) == 0 {
		list = modules[:5]
	}
	return slices.Contains(list, k)
}
func (e Engine) active(in c.Input, id string) bool {
	if len(in.Sources) > 0 && !slices.Contains(in.Sources, id) {
		return false
	}
	switch id {
	case "sec-edgar", "gleif":
		if e.Kind == "enrich" {
			return includes(in, "filings")
		}
		return (registry(in) == "gleif") == (id == "gleif")
	case "github":
		return includes(in, "social")
	case "wikidata":
		return includes(in, "overview") || includes(in, "social")
	case "wayback":
		return includes(in, "history") && companyURL(in.String("company")) != nil
	case "linkedin", "hn":
		return in.Bool(id, false)
	}
	return e.Kind == "jobs" && slices.Contains([]string{"", "auto", id}, in.String("ats")) || e.Kind == "enrich" && includes(in, "jobs")
}
func (e Engine) Plan(in c.Input) (c.EnginePlan, error) {
	s := e.Spec()
	p := c.EnginePlan{Command: s.Name(), MaxRequests: s.MaxRequests}
	raw := strings.TrimSpace(in.String(s.Args[0].Name))
	if raw == "" {
		return p, c.UsageError("missing " + s.Args[0].Name)
	}
	if e.Kind == "enrich" {
		for _, k := range in.List("include") {
			if !slices.Contains(modules, k) {
				return p, c.UsageError("unknown module " + k)
			}
		}
	}
	for _, src := range s.Sources {
		if !e.active(in, src.ID) {
			continue
		}
		for _, origin := range src.Origins {
			p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassFixed, Kind: c.EventHTTP, Method: "GET", Target: origin, Source: src.ID, Sends: src.Sends})
		}
	}
	u := companyURL(raw)
	if u == nil && e.Kind != "filings" && strings.ContainsAny(raw, ":/@?#") {
		return p, c.UsageError("invalid domain or HTTPS URL")
	}
	if e.Kind == "tech" && u == nil {
		return p, c.UsageError("expected HTTPS website or domain")
	}
	if u != nil && e.Kind != "filings" {
		paths := []string{}
		if e.Kind == "tech" {
			paths = []string{u.String()}
			if in.Int("pages", 5) > 1 {
				paths = append(paths, "https://"+u.Host+"/<linked same-site pages>")
			}
		}
		if e.Kind == "enrich" && (includes(in, "overview") || includes(in, "people") || includes(in, "tech") || includes(in, "social")) {
			paths = append(paths, "https://"+u.Host+"/", "https://"+u.Host+"/about")
		}
		if (e.Kind == "jobs" && cmp.Or(in.String("ats"), "auto") == "auto") || (e.Kind == "enrich" && includes(in, "jobs")) || in.String("ats") == "workday" {
			paths = append(paths, "https://"+u.Host+"/careers")
		}
		for _, path := range paths {
			p.Targets = append(p.Targets, c.PlannedAction{Kind: c.EventHTTP, Method: "GET", Source: "directed", Class: c.ClassDirected, Target: path, Sends: []string{"public page path"}})
		}
		if e.Kind == "tech" || e.Kind == "enrich" && (includes(in, "dns") || includes(in, "tech")) {
			for _, q := range mailQueries(u.Hostname()) {
				p.Targets = append(p.Targets, c.PlannedAction{Kind: c.EventDNS, QType: q.Type, Class: c.ClassDirected, Target: q.Name, Sends: []string{"domain and record type"}})
			}
		}
	}
	if len(p.Targets) == 0 {
		return p, c.UsageError("no available sources for that input; use a domain for website and DNS checks")
	}
	return p, nil
}
func (e Engine) Run(ctx context.Context, in c.Input, env c.Env) c.EngineResult {
	r := c.NewResult(e.Spec().Name())
	if _, err := e.Plan(in); err != nil {
		r.Fail(err)
		return r
	}
	if in.Limit <= 0 {
		in.Limit = e.Spec().DefaultLimit
	}
	switch e.Kind {
	case "tech":
		tech(ctx, env, in, &r)
	case "jobs":
		jobs(ctx, env, in, &r)
	case "filings":
		rows, err := filings(ctx, env, in)
		if err != nil && len(rows) > 0 {
			r.Warn(err.Error(), true)
		} else {
			r.Fail(err)
		}
		for _, row := range rows {
			r.Add(row)
		}
	case "enrich":
		enrich(ctx, env, in, &r)
	}
	return r
}

func get(ctx context.Context, env c.Env, src, target string) (*c.HTTPResponse, error) {
	resp, err := env.Net.Fetch(ctx, c.HTTPRequest{Source: src, URL: target, Method: "GET"})
	if err != nil {
		return nil, err
	}
	if resp.Status == 404 {
		return nil, c.NotFoundError(src + ": not found")
	}
	if err := webpage.CheckHTML(resp); err != nil {
		return nil, err
	}
	if resp.Status >= 400 {
		msg := fmt.Sprintf("%s: HTTP %d", src, resp.Status)
		if resp.Status == 403 || resp.Status == 429 || resp.Status == 999 {
			return nil, &c.NetError{Kind: c.ErrWalled, Msg: msg, Status: resp.Status}
		}
		return nil, fmt.Errorf("%s", msg)
	}
	if resp.Truncated {
		return nil, &c.NetError{Kind: c.ErrTooLarge, Msg: src + " response truncated"}
	}
	return resp, nil
}
func readJSON(ctx context.Context, env c.Env, src, target string, v any) error {
	resp, err := get(ctx, env, src, target)
	if err != nil {
		return err
	}
	return json.Unmarshal(resp.Body, v)
}

func evidence(field, value, source, target, method string) c.Evidence {
	return c.Evidence{Field: field, Value: value, Source: source, URL: target, Method: method}
}
