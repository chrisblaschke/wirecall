package websearch

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

type Engine struct{}

const maxReads = 10

func (Engine) Spec() contracts.EngineSpec {
	const summary = "Search public web indexes in parallel, merge ranked results and optionally read top pages."
	return contracts.EngineSpec{
		Path: []string{"web", "search"}, Summary: summary, ItemType: contracts.ItemHit, DefaultLimit: 10, MaxLimit: 50, MaxRequests: 25,
		Directed: contracts.DirectedSpec{MaxDiscovered: maxReads}, Sources: Sources(),
		MCP: &contracts.MCPSpec{Tool: "web_search", Description: summary, ReadOnly: true, OpenWorld: true},
		Args: []contracts.ArgSpec{
			{Name: "query", Kind: contracts.ArgString, Help: "Search query (including site: or quoted phrases)", Positional: true, Variadic: true, Required: true},
			{Name: "engines", Kind: contracts.ArgList, Help: "bing, ddg, wikipedia, news, or local"},
			{Name: "site", Kind: contracts.ArgString, Help: "Restrict results to this host or path"},
			{Name: "time-range", Kind: contracts.ArgEnum, Enum: []string{"day", "week", "month", "year"}, Help: "Request a freshness filter where supported"},
			{Name: "region", Kind: contracts.ArgString, Help: "Regional preference, e.g. us-en"},
			{Name: "objective", Kind: contracts.ArgString, Help: "Select passages locally from --read pages"},
		},
		Examples: []contracts.Example{{Title: "Search for Go documentation", CLI: `wirecall web search "Go documentation"`, Args: map[string]any{"query": "Go documentation"}}},
	}
}

func query(in contracts.Input) contracts.SearchQuery {
	q := contracts.SearchQuery{Query: in.String("query"), Limit: in.Limit, Site: in.String("site"), TimeRange: in.String("time-range"), Region: in.String("region"), Engines: in.List("engines")}
	if len(q.Engines) == 0 {
		q.Engines = in.Sources
	}
	return q
}

func (e Engine) Plan(in contracts.Input) (contracts.EnginePlan, error) {
	p := contracts.EnginePlan{Command: "web search", MaxRequests: e.Spec().MaxRequests}
	if in.NoIndex {
		return p, contracts.UsageError("web search requires an index")
	}
	q := query(in)
	if strings.TrimSpace(q.Query) == "" {
		return p, contracts.UsageError("missing search query")
	}
	if in.Read < 0 || in.Read > maxReads {
		return p, contracts.UsageError(fmt.Sprintf("--read must be between 0 and %d", maxReads))
	}
	if len(in.Sources) > 0 && len(in.List("engines")) > 0 {
		return p, contracts.UsageError("choose --sources or --engines")
	}
	engines, err := choose(q)
	if err != nil {
		return p, err
	}
	for _, engine := range engines {
		if engine == "local" {
			continue
		}
		req := direct(engine, q)
		endpoint, _, _ := strings.Cut(req.URL, "?")
		p.Targets = append(p.Targets, contracts.PlannedAction{Kind: contracts.EventHTTP, Source: req.Source, Class: contracts.ClassFixed, Method: "GET", Target: endpoint, Sends: []string{"your search query and search filters"}})
	}
	p.Targets = append(p.Targets, contracts.PlannedAction{Kind: contracts.EventHTTP, Source: "local", Class: contracts.ClassLocal, Method: "GET or POST", Target: "<WIRECALL_SEARCH_URL, if configured>", Note: "CLI only; replaces public indexes when configured", Sends: []string{"your search query and search filters"}})
	if in.Read > 0 {
		p.Targets = append(p.Targets, contracts.PlannedAction{Kind: contracts.EventHTTP, Source: "discovered", Class: contracts.ClassDiscovered, Method: "GET", Target: fmt.Sprintf("<up to %d top result URLs>", in.Read), Sends: []string{"result URL path and query"}})
	}
	return p, nil
}

func (e Engine) Run(ctx context.Context, in contracts.Input, env contracts.Env) contracts.EngineResult {
	res := contracts.NewResult("web search")
	if _, err := e.Plan(in); err != nil {
		res.Fail(err)
		return res
	}
	q := query(in)
	var hits []contracts.SearchHit
	var err error
	var rows []sourceResult
	searcher := env.Search
	if searcher == nil {
		searcher = &Searcher{Net: env.Net}
	}
	if live, ok := searcher.(*Searcher); ok {
		hits, rows, err = live.search(ctx, q)
		for _, row := range rows {
			res.Source(row.status)
			if row.status.Reason != "" {
				res.Warn(row.status.ID+": "+row.status.Reason, true)
			}
		}
	} else {
		var rep contracts.SearchReport
		rep, err = searcher.SearchDetailed(ctx, q)
		hits = rep.Hits
		rep.Record(&res)
	}
	if err != nil {
		res.Fail(err)
		return res
	}
	if in.Read > 0 && env.Net == nil {
		res.Warn("cannot read results: web transport unavailable", true)
	} else if in.Read > 0 {
		readHits(ctx, env.Net, in, hits, rows, &res)
	}
	for _, h := range hits {
		res.Add(h)
	}
	return res
}

func readHits(ctx context.Context, net contracts.Net, in contracts.Input, hits []contracts.SearchHit, rows []sourceResult, res *contracts.EngineResult) {
	// Preserve the URL as it appeared on the wire for transport provenance.
	original := map[string]string{}
	for _, row := range rows {
		for _, h := range row.hits {
			original[textx.CanonicalURL(h.URL)] = h.URL
		}
	}
	objective := cmp.Or(in.String("objective"), in.String("query"))
	input := contracts.Input{Args: map[string]any{"objective": objective}}
	var wg sync.WaitGroup
	warnings := make([]string, min(in.Read, len(hits)))
	slots := make(chan struct{}, 4)
	for i := range warnings {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			raw := cmp.Or(original[hits[i].URL], hits[i].URL)
			p, err := webpage.Read(ctx, net, contracts.HTTPRequest{URL: raw, Source: "discovered", Method: "GET"}, input)
			if err != nil {
				warnings[i] = fmt.Sprintf("read rank %d: %s", i+1, err)
				return
			}
			hits[i].Excerpt = p.Excerpt
			if p.Truncated {
				warnings[i] = fmt.Sprintf("read rank %d: truncated", i+1)
			}
		})
	}
	wg.Wait()
	for _, w := range warnings {
		if w != "" {
			res.Warn(w, true)
		}
	}
}
