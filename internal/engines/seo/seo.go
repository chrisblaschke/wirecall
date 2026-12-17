package seo

import (
	"context"
	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"net/url"
	"slices"
	"strings"
)

type Engine struct{ Kind string }

var sections = []string{"meta", "content", "links", "headers", "tls", "robots", "sitemap", "schema"}

func (e Engine) Spec() c.EngineSpec {
	s := c.EngineSpec{Path: []string{"seo", e.Kind}, ItemType: c.ItemRecord, MaxRequests: 32, Directed: c.DirectedSpec{Scope: c.ScopeSameSite, AllowHTTP: true, MaxPages: 24}}
	arg := c.ArgSpec{Name: "url", Target: c.TargetURL, Kind: c.ArgString, Help: "Page URL", Positional: true, Required: true}
	sample := "https://example.com/"
	switch e.Kind {
	case "audit":
		s.Summary = "Audit page content and search visibility"
		s.ItemType = c.ItemFinding
		s.Args = []c.ArgSpec{{Name: "check-links", Kind: c.ArgInt, Min: new(0), Max: new(20), Help: "Check up to N internal links"}, {Name: "only", Kind: c.ArgList, Help: "Sections: " + strings.Join(sections, ",")}}
	case "dns":
		s.Summary = "Check domain and mail DNS configuration"
		arg.Name = "domain"
		arg.Help = "Domain to check"
		arg.Target = c.TargetDomain
		sample = "example.com"
		s.Sources = resolvers
		s.Directed = c.DirectedSpec{Scope: c.ScopeSameSite, DNS: true}
		s.Args = []c.ArgSpec{{Name: "dkim-selectors", Kind: c.ArgList, Max: new(10), Help: "Known mail DKIM selectors"}, {Name: "doh", Kind: c.ArgEnum, Enum: []string{"google", "cloudflare", "quad9"}, Help: "Use a DNS-over-HTTPS resolver for additional checks"}}
	case "headers":
		s.Summary = "Review publishing and security headers for a page"
		s.Args = []c.ArgSpec{{Name: "tls", Kind: c.ArgBool, Help: "Include the negotiated TLS connection"}, {Name: "chain", Kind: c.ArgBool, Help: "Show redirect hops"}}
	case "subdomains":
		s.Summary = "Discover public subdomains from certificate transparency logs and web archives"
		arg.Name = "domain"
		arg.Help = "Domain to inspect"
		arg.Target = c.TargetDomain
		sample = "example.com"
		s.DefaultLimit = 100
		s.MaxLimit = 500
		s.MaxRequests = 60
		s.Sources = subdomainSources
		s.Directed = c.DirectedSpec{Scope: c.ScopeSameSite, DNS: true}
		s.Args = []c.ArgSpec{{Name: "resolve", Kind: c.ArgBool, Help: "Resolve discovered subdomains via DNS (A/AAAA)"}}
	}
	s.Args = append([]c.ArgSpec{arg}, s.Args...)
	s.MCP = &c.MCPSpec{Tool: "seo_" + e.Kind, Title: s.Name(), Description: s.Summary, ReadOnly: true, OpenWorld: true}
	s.Examples = []c.Example{{Title: s.Summary, CLI: "wirecall " + s.Name() + " " + sample, Args: map[string]any{arg.Name: sample}}}
	return s
}

func selected(in c.Input, section string) bool {
	only := in.List("only")
	return len(only) == 0 || slices.Contains(only, section)
}

func (e Engine) Plan(in c.Input) (c.EnginePlan, error) {
	s := e.Spec()
	p := c.EnginePlan{Command: s.Name(), MaxRequests: s.MaxRequests}
	if e.Kind == "dns" {
		queries, err := dnsQueries(in)
		if err != nil {
			return p, err
		}
		for _, q := range queries {
			p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassDirected, Kind: c.EventDNS, QType: q.Type, Source: "directed", Target: q.Name, Sends: []string{"record name and type"}})
		}
		for _, src := range s.Sources {
			if src.ID == in.String("doh") {
				p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassFixed, Source: src.ID, Kind: c.EventHTTP, Method: "GET", Target: src.Origins[0], Sends: src.Sends})
			}
		}
		return p, nil
	}
	if e.Kind == "subdomains" {
		domain, err := subdomainHost(in)
		if err != nil {
			return p, err
		}
		for _, src := range s.Sources {
			if in.UseSource(src) {
				p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassFixed, Source: src.ID, Kind: c.EventHTTP, Method: "GET", Target: src.Origins[0], Sends: src.Sends})
			}
		}
		if len(p.Targets) == 0 {
			return p, c.UsageError("no enabled subdomain sources")
		}
		if in.Bool("resolve", false) {
			p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassDirected, Kind: c.EventDNS, QType: "A/AAAA", Source: "directed", Target: "*." + domain, Sends: []string{"discovered subdomain names"}})
		}
		return p, nil
	}
	target := in.String("url")
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return p, c.UsageError("expected a public HTTP or HTTPS URL")
	}
	add := func(method, target string) {
		p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassDirected, Kind: c.EventHTTP, Source: "directed", Method: method, Target: target, Sends: []string{"page path and query"}})
	}
	add("GET", u.String())
	if e.Kind == "audit" {
		for _, k := range in.List("only") {
			if !slices.Contains(sections, k) {
				return p, c.UsageError("unknown audit section " + k)
			}
		}
		base := u.Scheme + "://" + u.Host
		if selected(in, "robots") {
			add("GET", base+"/robots.txt")
		}
		if selected(in, "sitemap") {
			add("GET", base+"/sitemap.xml")
		}
		if selected(in, "links") && in.Int("check-links", 0) > 0 {
			add("HEAD", base+"/<linked internal pages>")
		}
	}
	return p, nil
}

func (e Engine) Run(ctx context.Context, in c.Input, env c.Env) c.EngineResult {
	r := c.NewResult(e.Spec().Name())
	p, err := e.Plan(in)
	if err != nil {
		r.Fail(err)
		return r
	}
	if e.Kind == "dns" {
		dns(ctx, env, in, &r)
		return r
	}
	if e.Kind == "subdomains" {
		subdomains(ctx, env, in, &r)
		return r
	}
	if e.Kind == "audit" {
		audit(ctx, env, in, p, &r)
		return r
	}
	target := p.Targets[0].Target
	resp, err := env.Net.Fetch(ctx, c.HTTPRequest{Source: "directed", Method: "GET", URL: target})
	if err != nil {
		r.Fail(err)
		return r
	}
	r.Add(headers(target, resp, true, in.Bool("tls", false), in.Bool("chain", false)))
	return r
}
