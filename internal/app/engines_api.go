package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"

	"github.com/chrisblaschke/wirecall/connectors"
	"github.com/chrisblaschke/wirecall/internal/catalog"
	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/plan"
	"github.com/chrisblaschke/wirecall/internal/search"
)

var loadCatalog = sync.OnceValue(func() *catalog.Catalog {
	cat, err := catalog.LoadFS(connectors.FS)
	if err != nil {
		panic(err)
	}
	return cat
})

// EmbeddedCatalog validates the compiled-in manifests on first use. A broken
// build must fail before publishing a spec or opening a transport session.
func EmbeddedCatalog() *catalog.Catalog { return loadCatalog() }

var searchIndex = sync.OnceValue(func() *search.Index {
	return search.NewIndex(EmbeddedCatalog())
})

type apiEngine struct {
	spec c.EngineSpec
	full func() c.EngineSpec
}

// Usage exposes the command metadata needed for flags and help, without
// materializing provider sources. Execution always uses Engine.Spec().
type Usage struct{ Engine c.Engine }

func (u Usage) Spec() c.EngineSpec {
	if e, ok := u.Engine.(apiEngine); ok {
		return e.spec
	}
	return u.Engine.Spec()
}

func init() {
	operation := c.ArgSpec{Name: "op", Help: "Catalog operation ID", Kind: c.ArgString, Positional: true, Required: true}
	register := func(name, summary, sample string, args ...c.ArgSpec) {
		ex := c.Example{Title: summary, CLI: "wirecall api " + name, Args: map[string]any{}}
		if sample != "" {
			ex.CLI += " " + sample
			ex.Args[args[0].Name] = sample
		}
		s := c.EngineSpec{Path: []string{"api", name}, Summary: summary, Args: args, Examples: []c.Example{ex}, ItemType: c.ItemRecord}
		full := func() c.EngineSpec { return s }
		switch name {
		case "search":
			s.MCP = &c.MCPSpec{Tool: "api_search", Title: summary, Description: summary, ReadOnly: true}
			s.DefaultLimit = 20
			s.MaxLimit = 100
		case "run":
			s.MCP = &c.MCPSpec{Tool: "api_call", Title: summary, Description: summary, ReadOnly: true, OpenWorld: true}
			s.MaxRequests = 50
			full = sync.OnceValue(func() c.EngineSpec { return withProviders(s) })
		}
		defaultRegistry.register(s, apiEngine{s, full})
	}
	register("providers", "List the embedded public API providers", "")
	register("inspect", "Show a catalog operation and its input schema", "hackernews.front_page", operation)
	register("search", "Search the offline catalog", "jobs",
		c.ArgSpec{Name: "query", Help: "Search words", Kind: c.ArgString, Positional: true},
		c.ArgSpec{Name: "provider", Help: "Provider ID", Kind: c.ArgString},
		c.ArgSpec{Name: "category", Help: "Category filter", Kind: c.ArgString},
		c.ArgSpec{Name: "tag", Help: "Tag filter", Kind: c.ArgString},
		c.ArgSpec{Name: "no-key", Help: "Only operations needing no configuration", Kind: c.ArgBool})
	register("run", "Call a read-only catalog operation", "hackernews.front_page", operation,
		c.ArgSpec{Name: "arg", Help: "Operation parameter (name=value, repeatable)", Kind: c.ArgKV},
		c.ArgSpec{Name: "input", Short: "i", Help: "Parameters as a JSON object", Kind: c.ArgString},
		c.ArgSpec{Name: "all-pages", Help: "Follow the documented page or offset sequence", Kind: c.ArgBool},
		c.ArgSpec{Name: "max-pages", Help: "Maximum pages with --all-pages", Kind: c.ArgInt, Min: new(1), Max: new(50)})
}

func (e apiEngine) Spec() c.EngineSpec { return e.full() }

func withProviders(s c.EngineSpec) c.EngineSpec {
	providers := EmbeddedCatalog().Providers()
	if len(providers) == 0 {
		panic("empty embedded catalog")
	}
	s.Sources = make([]c.SourceSpec, 0, len(providers))
	for _, p := range providers {
		s.Sources = append(s.Sources, c.SourceSpec{ID: p.ID, Origins: p.AllowedOrigins, Sends: []string{"selected operation parameters (see api inspect)"}, Default: true})
	}
	if err := s.Validate(); err != nil {
		panic(err)
	}
	return s
}

// Keep numeric IDs exact in both directions. A decoder alone accepts a
// stream of values; api run expects exactly one JSON document.
func decodeAPIJSON(data []byte, dst any) bool {
	if !json.Valid(data) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(dst) == nil
}

func (e apiEngine) build(cat *catalog.Catalog, in c.Input) (*plan.BuiltPlan, *c.PaginationSpec, string, error) {
	op, provider, ok := cat.OperationWithProvider(in.String("op"))
	if !ok {
		return nil, nil, "", c.UsageError("unknown catalog operation; try api search")
	}
	if e.spec.Path[1] == "inspect" {
		return nil, nil, "", nil
	}
	if len(in.Sources) > 0 && !slices.Contains(in.Sources, provider.ID) {
		return nil, nil, "", c.UsageError("the selected provider is not in --sources")
	}
	args := map[string]any{}
	if raw := in.String("input"); raw != "" {
		if !decodeAPIJSON([]byte(raw), &args) || args == nil {
			return nil, nil, "", c.UsageError("-i expects a JSON object")
		}
	}
	kv := in.KV("arg")
	for k, v := range kv {
		args[k] = v
	}
	for _, p := range op.Params {
		if v, ok := kv[p.Name]; ok && p.Type != "string" {
			var decoded any
			if !decodeAPIJSON([]byte(v), &decoded) {
				return nil, nil, "", c.UsageError("invalid " + p.Type + " for " + p.Name)
			}
			args[p.Name] = decoded
		}
	}
	opts := c.ExecutionOptions{AllPages: in.Bool("all-pages", false), MaxPages: in.Int("max-pages", 0)}
	if opts.MaxPages > 50 {
		return nil, nil, "", c.UsageError("maximum 50 pages")
	}
	b, err := (plan.Planner{}).Build(provider, op, args, opts)
	if err != nil {
		return nil, nil, "", c.UsageError(err.Error())
	}
	return b, op.Pagination, op.Output.ExtractPath, nil
}

func (e apiEngine) Plan(in c.Input) (c.EnginePlan, error) {
	cat := EmbeddedCatalog()
	p := c.EnginePlan{Command: e.spec.Name()}
	switch e.spec.Path[1] {
	case "inspect", "run":
		b, _, _, err := e.build(cat, in)
		if err != nil || b == nil {
			return p, err
		}
		pub := b.Public
		p.MaxRequests = pub.PageLimit
		p.Targets = []c.PlannedAction{{Source: pub.ProviderID, Class: c.ClassFixed, Kind: c.EventHTTP, Method: pub.Method, Target: pub.URL, Sends: pub.DataDisclosure}}
		if pub.AuthRequired {
			p.Notes = append(p.Notes, "Requires "+pub.AuthEnvHint)
		}
	}
	return p, nil
}

func (e apiEngine) Run(ctx context.Context, in c.Input, env c.Env) c.EngineResult {
	cat := EmbeddedCatalog()
	r := c.NewResult(e.spec.Name())
	switch e.spec.Path[1] {
	case "providers":
		for _, p := range cat.Providers() {
			r.Add(p)
		}
	case "search":
		q := search.Query{Text: in.String("query"), Provider: in.String("provider"), Category: in.String("category"), Tag: in.String("tag"), NoKeyOnly: in.Bool("no-key", false), Limit: in.Limit}
		for _, hit := range searchIndex().Search(q) {
			r.Add(hit)
		}
	case "inspect":
		op, _, ok := cat.OperationWithProvider(in.String("op"))
		if !ok {
			r.Fail(c.UsageError("unknown catalog operation; try api search"))
		} else {
			r.Add(op)
		}
	case "run":
		// Never echo raw -i or --arg values into the result envelope.
		r.Query = map[string]any{"op": in.String("op")}
		b, pg, path, err := e.build(cat, in)
		if err == nil {
			err = runPages(ctx, env.Net, &r, b, pg, path)
		}
		if err != nil && r.Count > 0 {
			r.Warn("Pagination stopped: "+err.Error(), true)
		} else {
			r.Fail(err)
		}
	}
	return r
}

func runPages(ctx context.Context, net c.Net, r *c.EngineResult, b *plan.BuiltPlan, pg *c.PaginationSpec, path string) error {
	req := b.Request()
	var pos big.Int
	if pg != nil {
		if pg.Style == c.PageStyle {
			pos.SetInt64(1)
		}
		if values := b.QueryParams[pg.ParamName]; len(values) > 0 {
			if _, ok := pos.SetString(values[0], 10); !ok {
				return c.UsageError("invalid pagination parameter")
			}
		}
		path = cmp.Or(path, pg.ItemsPath)
	}
	for range b.Public.PageLimit {
		resp, err := net.Fetch(ctx, req)
		if err != nil {
			return err
		}
		items, done, err := pageItems(resp, req, path)
		if err != nil {
			return err
		}
		r.Add(items...)
		if done || pg == nil || len(items) == 0 {
			return nil
		}
		step := 1
		if pg.Style == c.OffsetStyle {
			step = len(items)
		}
		pos.Add(&pos, big.NewInt(int64(step)))
		req = b.RequestWith(map[string]string{pg.ParamName: pos.String()})
	}
	return nil
}

func pageItems(resp *c.HTTPResponse, req c.HTTPRequest, path string) ([]any, bool, error) {
	switch {
	case resp.Status == 404:
		return nil, true, c.NotFoundError("provider returned HTTP 404")
	case resp.Status == 401 || resp.Status == 403 || resp.Status == 429:
		return nil, true, &c.NetError{Kind: c.ErrWalled, Status: resp.Status, Msg: fmt.Sprintf("%s: HTTP %d", req.Source, resp.Status)}
	case resp.Status >= 400:
		return nil, true, fmt.Errorf("%s: HTTP %d", req.Source, resp.Status)
	case resp.Truncated:
		return nil, true, &c.NetError{Kind: c.ErrTooLarge, Msg: "provider response truncated"}
	case req.Method == "HEAD" || resp.Status == 204:
		return nil, true, nil
	}
	var root any
	if !decodeAPIJSON(resp.Body, &root) {
		if path != "" || strings.Contains(resp.Get("Content-Type"), "json") {
			return nil, true, fmt.Errorf("invalid JSON from %s", req.Source)
		}
		return []any{string(resp.Body)}, true, nil
	}
	value := root
	if path != "" {
		for part := range strings.SplitSeq(path, ".") {
			obj, _ := value.(map[string]any)
			var ok bool
			if value, ok = obj[part]; !ok {
				return nil, true, fmt.Errorf("missing response field %s", path)
			}
		}
	}
	items, list := value.([]any)
	if !list {
		return []any{value}, true, nil
	}
	obj, _ := root.(map[string]any)
	return items, obj["has_more"] == false, nil
}
