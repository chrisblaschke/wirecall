package webpage

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

type Engine string

const (
	Scrape   Engine = "scrape"
	Map      Engine = "map"
	Links    Engine = "links"
	maxURLs         = 20
	maxPages        = 100
)

func (e Engine) Spec() contracts.EngineSpec {
	example := "https://example.org/"
	arg := contracts.ArgSpec{Name: "url", Kind: contracts.ArgString, Target: contracts.TargetURL, Help: "Public HTTP(S) URL", Required: true, Positional: true}
	spec := contracts.EngineSpec{Path: []string{"web", string(e)}, ItemType: contracts.ItemRecord, MaxRequests: 40,
		Directed: contracts.DirectedSpec{Scope: contracts.ScopeSameSite, AllowHTTP: true, MaxPages: maxPages}}
	var flags []contracts.ArgSpec
	var value any = example
	switch e {
	case Scrape:
		spec.Summary = "Read public pages and extract clean content, metadata and selected fields."
		spec.ItemType = contracts.ItemPage
		spec.Sources = rewrites
		arg.Kind = contracts.ArgList
		arg.Variadic = true
		arg.MCPName = "urls"
		value = []string{example}
		arg.Max = new(maxURLs)
		flags = []contracts.ArgSpec{
			{Name: "as", Kind: contracts.ArgEnum, Enum: []string{"markdown", "text", "html", "json"}, Default: "markdown", Help: "Content format"},
			{Name: "select", Kind: contracts.ArgKV, Help: "Extract text with name=CSS (repeatable)"},
			{Name: "section", Kind: contracts.ArgString, Help: "Read a section by heading or ID"},
			{Name: "max-chars", Kind: contracts.ArgInt, Default: 40000, Min: new(1), Max: new(1000000), Help: "Maximum content characters per page"},
			{Name: "objective", Kind: contracts.ArgString, Help: "Rank excerpts locally for this objective"},
			{Name: "links", Kind: contracts.ArgBool, Help: "Include page links"},
			{Name: "ua", Kind: contracts.ArgEnum, Enum: []string{"honest", "browser"}, Default: "honest", Help: "User agent profile"},
		}
	case Map:
		spec.Summary = "List same-site URLs from sitemaps and a robots-aware breadth-first crawl."
		spec.DefaultLimit = 50
		spec.MaxLimit = 500
		spec.MaxRequests = 80
		flags = []contracts.ArgSpec{
			{Name: "depth", Kind: contracts.ArgInt, Default: 2, Min: new(0), Max: new(6), Help: "Maximum link depth from the start page"},
			{Name: "sitemap-only", Kind: contracts.ArgBool, Help: "Read robots and sitemaps only"},
			{Name: "include", Kind: contracts.ArgString, Help: "Include URLs containing this substring"},
			{Name: "exclude", Kind: contracts.ArgString, Help: "Skip URLs containing this substring"},
			{Name: "ignore-robots", Kind: contracts.ArgBool, CLIOnly: true, Help: "Explicitly ignore robots.txt rules"},
		}
	case Links:
		spec.Summary = "List unique page links and optionally check same-site HTTP status."
		spec.DefaultLimit = 100
		spec.MaxLimit = 500
		flags = []contracts.ArgSpec{
			{Name: "internal", Kind: contracts.ArgBool, Help: "Only internal links"},
			{Name: "external", Kind: contracts.ArgBool, Help: "Only external links"},
			{Name: "check", Kind: contracts.ArgBool, Help: "Check same-site destinations with HEAD"},
		}
	}
	spec.MCP = &contracts.MCPSpec{Tool: "web_" + string(e), Description: spec.Summary, ReadOnly: true, OpenWorld: true}
	spec.Args = append([]contracts.ArgSpec{arg}, flags...)
	spec.Examples = []contracts.Example{{Title: spec.Summary, CLI: "wirecall " + spec.Name() + " " + example, Args: map[string]any{"url": value}}}
	return spec
}

func (e Engine) Plan(in contracts.Input) (contracts.EnginePlan, error) {
	spec := e.Spec()
	p := contracts.EnginePlan{Command: spec.Name(), MaxRequests: spec.MaxRequests}
	urls := in.List("url")
	if len(urls) == 0 || len(urls) > maxURLs || e != Scrape && len(urls) != 1 {
		return p, contracts.UsageError("provide a public URL (up to 20 for scrape)")
	}
	if e == Links && in.Bool("internal", false) && in.Bool("external", false) {
		return p, contracts.UsageError("choose --internal or --external, not both")
	}
	if e == Map && (in.Int("depth", 2) < 0 || in.Int("depth", 2) > 6) {
		return p, contracts.UsageError("depth must be between 0 and 6")
	}
	if e == Scrape {
		if n := in.Int("max-chars", 40000); n < 1 || n > 1000000 {
			return p, contracts.UsageError("max-chars must be between 1 and 1000000")
		}
		switch in.String("ua") {
		case "", "honest", "browser":
		default:
			return p, contracts.UsageError("unsupported user agent")
		}
		switch in.String("as") {
		case "", "markdown", "text", "html", "json":
		default:
			return p, contracts.UsageError("unsupported format")
		}
	}
	add := func(method, target, source string) {
		class := contracts.ClassDirected
		if source != "directed" {
			class = contracts.ClassFixed
		}
		p.Targets = append(p.Targets, contracts.PlannedAction{Kind: contracts.EventHTTP, Class: class, Source: source, Target: target, Method: method, Sends: []string{"requested URL path and query"}})
	}
	for _, raw := range urls {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
			return p, contracts.UsageError("expected an HTTP(S) URL without credentials")
		}
		if e == Map {
			origin := u.Scheme + "://" + u.Host
			add("GET", origin+"/robots.txt", "directed")
			add("GET", origin+"/sitemap.xml", "directed")
			add("GET", "<same-site sitemaps and robots.txt>", "directed")
			if in.Bool("sitemap-only", false) {
				continue
			}
			add("GET", fmt.Sprintf("<same-site links up to depth %d>", in.Int("depth", 2)), "directed")
		}
		req := request(in, raw, e == Scrape)
		add("GET", req.URL, req.Source)
		if e == Links && in.Bool("check", false) {
			add("HEAD", "<same-site links>", "directed")
		}
	}
	return p, nil
}

func (e Engine) Run(ctx context.Context, in contracts.Input, env contracts.Env) contracts.EngineResult {
	res := contracts.NewResult(e.Spec().Name())
	if _, err := e.Plan(in); err != nil {
		res.Fail(err)
		return res
	}
	if env.Net == nil {
		res.Fail(contracts.ConfigError("web transport is unavailable", "configure the network session"))
		return res
	}
	urls := in.List("url")
	switch e {
	case Scrape:
		scrape(ctx, in, env, urls, &res)
	case Map:
		crawl(ctx, in, env, urls[0], &res)
	case Links:
		links(ctx, in, env, urls[0], &res)
	}
	return res
}

// Keep result order deterministic and bound in-flight memory.
func parallel(n int, fn func(int)) {
	var wg sync.WaitGroup
	var next atomic.Int64
	for range min(4, n) {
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

func report(res *contracts.EngineResult, req contracts.HTTPRequest, err error, count int) {
	u, _ := url.Parse(req.URL)
	status := contracts.SourceStatus{ID: req.Source, Status: contracts.SourceOK, Items: count}
	if u != nil {
		status.Origin = u.Scheme + "://" + u.Host
	}
	if count == 0 {
		status.Status = contracts.SourceEmpty
	}
	if err != nil {
		status.Status = contracts.SourceFailed
		if d := contracts.ErrorFrom(err); d.ExitCode == contracts.ExitUpstreamRefused || d.ExitCode == contracts.ExitPolicy {
			status.Status = contracts.SourceBlocked
		}
		status.Reason = err.Error()
		res.Warn(strings.TrimSpace(status.Origin+" "+status.Status+": "+status.Reason), true)
	}
	res.Source(status)
}
