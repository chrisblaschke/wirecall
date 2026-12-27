package app

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

type fakeEngine struct {
	spec contracts.EngineSpec
	run  func(ctx context.Context, in contracts.Input, env contracts.Env) contracts.EngineResult
}

func (f fakeEngine) Spec() contracts.EngineSpec { return f.spec }
func (f fakeEngine) Plan(in contracts.Input) (contracts.EnginePlan, error) {
	return contracts.EnginePlan{Targets: []contracts.PlannedAction{{Kind: "http", Class: "directed", Target: in.String("url")}}, NetworkRequestsMade: 7}, nil
}
func (f fakeEngine) Run(ctx context.Context, in contracts.Input, env contracts.Env) contracts.EngineResult {
	return f.run(ctx, in, env)
}

func spec(path ...string) contracts.EngineSpec {
	return contracts.EngineSpec{
		Path: path, Summary: "test", ItemType: contracts.ItemPage, MaxRequests: 5, DefaultLimit: 3, MaxLimit: 10,
		Args:     []contracts.ArgSpec{{Name: "url", Kind: contracts.ArgString, Positional: true, Target: contracts.TargetURL}, {Name: "format", Kind: contracts.ArgEnum, Enum: []string{"md", "text"}, Default: "md"}},
		Sources:  []contracts.SourceSpec{{ID: "s1", Origins: []string{"https://b.example", "https://a.example"}, Sends: []string{"q"}}},
		Examples: []contracts.Example{{Title: "x", CLI: "wirecall " + strings.Join(path, " ")}},
	}
}

type fakeSession struct {
	*nettest.Fake
	opts   SessionOptions
	closed bool
}

func (s *fakeSession) Summary() contracts.NetworkSummary {
	return contracts.NetworkSummary{HTTP: s.Count("http"), DNS: s.Count("dns"), Trace: []contracts.NetEvent{{Kind: "http"}}}
}
func (s *fakeSession) Close() error { s.closed = true; return nil }

func TestAPISources(t *testing.T) {
	e, _ := Default().Lookup([]string{"api", "run"})
	if spec := e.Spec(); len(spec.Sources) != 23 || spec.Validate() != nil {
		t.Fatalf("incomplete api run sources: %+v", spec.Sources)
	}
}

func TestAPIIntegerPrecision(t *testing.T) {
	e, _ := Default().Lookup([]string{"api", "run"})
	const id = "9007199254740993"
	const target = "https://hacker-news.firebaseio.com/v0/item/" + id + ".json"
	for _, args := range []map[string]any{
		{"op": "hackernews.item", "input": `{"id":` + id + `}`},
		{"op": "hackernews.item", "arg": map[string]string{"id": id}},
	} {
		p, err := e.Plan(contracts.Input{Args: args})
		if err != nil || len(p.Targets) != 1 || p.Targets[0].Target != target {
			t.Errorf("plan %+v, err %v", p, err)
		}
	}
	const body = `{"id":9007199254740993,"kids":[18446744073709551615]}`
	f := nettest.New().AddJSON("https://hacker-news.firebaseio.com/v0/item/1.json", body)
	r := e.Run(t.Context(), contracts.Input{Args: map[string]any{"op": "hackernews.item", "input": `{"id":1}`}}, f.Env())
	got, err := json.Marshal(r.Items)
	if !r.OK || err != nil || string(got) != "["+body+"]" {
		t.Fatalf("result %s, err %v, engine error %v", got, err, r.Error)
	}
}

func TestAPIIntegerPagination(t *testing.T) {
	e, _ := Default().Lookup([]string{"api", "run"})
	const base = "https://hn.algolia.com/api/v1/search?hitsPerPage=10&page="
	f := nettest.New().AddJSON(base+"9223372036854775807&tags=front_page", `{"hits":[1]}`).
		AddJSON(base+"9223372036854775808&tags=front_page", `{"hits":[]}`)
	in := contracts.Input{Args: map[string]any{
		"op": "hackernews.front_page", "all-pages": true,
		"input": `{"page":9223372036854775807,"hitsPerPage":1e1}`,
	}}
	r := e.Run(t.Context(), in, f.Env())
	if !r.OK || r.Partial || r.Count != 1 || len(f.URLs()) != 2 {
		t.Fatal(r, f.URLs())
	}
}

func TestAPIStrictJSON(t *testing.T) {
	e, _ := Default().Lookup([]string{"api", "run"})
	for _, args := range []map[string]any{
		{"op": "hackernews.item", "input": `{"id":1} {}`},
		{"op": "hackernews.item", "arg": map[string]string{"id": "1 trailing"}},
		{"op": "hackernews.item", "input": `{"id":9007199254740993.5}`},
	} {
		if _, err := e.Plan(contracts.Input{Args: args}); err == nil {
			t.Errorf("accepted invalid arguments %v", args)
		}
	}
	f := nettest.New().AddJSON("https://hacker-news.firebaseio.com/v0/topstories.json", "[1] [2]")
	r := e.Run(t.Context(), contracts.Input{Args: map[string]any{"op": "hackernews.top_stories"}}, f.Env())
	if r.OK || r.Count != 0 {
		t.Fatal(r)
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	r.Register(fakeEngine{spec: spec("web", "scrape")})
	r.Register(fakeEngine{spec: spec("company", "enrich")})
	s2 := spec("seo", "dns")
	s2.Sources[0].Origins = []string{"https://a.example", "https://dns.google"}
	r.Register(fakeEngine{spec: s2})
	if all := r.All(); len(all) != 3 || all[0].Spec().Name() != "company enrich" || all[2].Spec().Name() != "web scrape" {
		t.Fatal("All order")
	}
	r.Register(fakeEngine{spec: spec("web beta", "arg")})
	if r.All()[2].Spec().Name() != "web scrape" {
		t.Fatal("path ordering lost component boundaries")
	}
	if _, ok := r.Lookup([]string{"web", "scrape"}); !ok {
		t.Fatal("Lookup")
	}
	if _, ok := r.Lookup([]string{"web"}); ok {
		t.Fatal("group is not a command")
	}
	if got := strings.Join(r.AllFixedOrigins(), ","); got != "https://a.example,https://b.example,https://dns.google" {
		t.Fatalf("origins %s", got)
	}
	for name, e := range map[string]contracts.Engine{
		"duplicate": fakeEngine{spec: spec("web", "scrape")},
		"prefix":    fakeEngine{spec: spec("web")},
		"extends":   fakeEngine{spec: spec("seo", "dns", "x")},
		"invalid":   fakeEngine{spec: contracts.EngineSpec{Path: []string{"bad"}}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: Register did not panic", name)
				}
			}()
			r.Register(e)
		}()
	}
}

func TestRunAndPlan(t *testing.T) {
	fake := nettest.New().AddHTML("https://site.example/", "<p>hi</p>")
	var got SessionOptions
	var sess *fakeSession
	a := &App{Registry: NewRegistry(), Sessions: func(o SessionOptions) (Session, error) {
		got = o
		sess = &fakeSession{Fake: fake, opts: o}
		return sess, nil
	}, Searcher: func(n contracts.Net, b *config.SearchBackend) contracts.WebSearcher {
		if b != nil {
			t.Error("MCP must not receive the local search backend")
		}
		return fake
	}}
	a.Registry.Register(fakeEngine{spec: spec("web", "scrape"), run: func(ctx context.Context, in contracts.Input, env contracts.Env) contracts.EngineResult {
		if _, ok := ctx.Deadline(); !ok || env.Search == nil || (in.Limit != 10 && in.Limit != 3) || in.String("format") != "md" {
			t.Errorf("env/input not prepared: %+v", in)
		}
		res := contracts.NewResult("ignored")
		resp, err := env.Net.Fetch(ctx, contracts.HTTPRequest{Source: "directed", URL: in.String("url")})
		if err != nil {
			res.Fail(err)
			return res
		}
		res.Add(contracts.Page{URL: resp.FinalURL, Status: resp.Status})
		return res
	}})

	res := a.Run(context.Background(), []string{"web", "scrape"}, contracts.Input{Args: map[string]any{"url": "https://site.example/"}, Limit: 50},
		Options{MCP: true, MaxRequests: 1000, Config: config.Env{Search: &config.SearchBackend{Kind: config.SearchSearXNG, Origin: "http://127.0.0.1:8888"}}})
	if !res.OK || res.Count != 1 || res.Command != "web scrape" || res.SchemaVersion != "2.0" || !res.UntrustedProviderOutput || res.Network.HTTP != 1 || res.Network.Trace != nil {
		t.Fatalf("result %+v", res)
	}
	if got.MaxRequests != MCPMaxRequests || !got.MCP || got.Input.String("url") != "https://site.example/" || !sess.closed {
		t.Fatalf("session options %+v", got)
	}
	if len(res.Warnings) != 2 || res.Query["url"] != "https://site.example/" || res.DurationMs < 0 {
		t.Fatalf("warnings/query %+v", res)
	}

	res = a.Run(context.Background(), []string{"web", "scrape"}, contracts.Input{Args: map[string]any{"url": "https://other.example/"}}, Options{TraceNet: true})
	if res.OK || res.ExitCode() != contracts.ExitRuntime || len(res.Network.Trace) != 1 || res.Items == nil {
		t.Fatalf("missing fixture should fail cleanly: %+v", res)
	}

	p, err := a.Plan([]string{"web", "scrape"}, contracts.Input{Args: map[string]any{"url": "https://x.example"}})
	if err != nil || p.NetworkRequestsMade != 0 || p.Command != "web scrape" || p.MaxRequests != 5 || p.Targets[0].Target != "https://x.example" {
		t.Fatalf("plan %+v %v", p, err)
	}
	if _, err := a.Plan([]string{"nope"}, contracts.Input{}); err == nil {
		t.Fatal("unknown plan")
	}
	if res := a.Run(context.Background(), []string{"nope"}, contracts.Input{}, Options{}); res.ExitCode() != contracts.ExitUsage || res.Command != "nope" {
		t.Fatalf("unknown command %+v", res)
	}
}

func TestRunEdgeCases(t *testing.T) {
	a := &App{Registry: NewRegistry()}
	local := spec("api", "search")
	local.MaxRequests = 0
	a.Registry.Register(fakeEngine{spec: local, run: func(ctx context.Context, in contracts.Input, env contracts.Env) contracts.EngineResult {
		_, err := env.Net.Fetch(ctx, contracts.HTTPRequest{URL: "https://x.example"})
		var ne *contracts.NetError
		if !errors.As(err, &ne) || ne.Kind != contracts.ErrScope || env.Search != nil {
			t.Error("local engines must get a deny-all Net")
		}
		return contracts.EngineResult{} // forgot NewResult
	}})
	a.Registry.Register(fakeEngine{spec: spec("boom", "now"), run: func(context.Context, contracts.Input, contracts.Env) contracts.EngineResult {
		panic("kaboom")
	}})
	res := a.Run(context.Background(), []string{"api", "search"}, contracts.Input{}, Options{})
	if !res.OK || res.Items == nil || res.Warnings == nil || res.UntrustedProviderOutput {
		t.Fatalf("local result %+v", res)
	}
	res = a.Run(context.Background(), []string{"boom", "now"}, contracts.Input{}, Options{})
	if res.OK || !strings.Contains(res.Error.Message, "not wired") {
		t.Fatalf("unwired transport %+v", res.Error)
	}
	a.Sessions = func(SessionOptions) (Session, error) { return &fakeSession{Fake: nettest.New()}, nil }
	res = a.Run(context.Background(), []string{"boom", "now"}, contracts.Input{}, Options{Timeout: time.Second})
	if res.OK || !strings.Contains(res.Error.Message, "kaboom") || res.ExitCode() != contracts.ExitRuntime {
		t.Fatalf("panic not contained %+v", res.Error)
	}
	a.Sessions = func(SessionOptions) (Session, error) { return nil, contracts.ConfigError("bad", "") }
	if res := a.Run(context.Background(), []string{"boom", "now"}, contracts.Input{}, Options{}); res.ExitCode() != contracts.ExitConfig {
		t.Fatal("session error")
	}
}

// panicSession fails every network call the way the F-03 transport bug did.
type panicSession struct{ fakeSession }

func (*panicSession) Fetch(context.Context, contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
	panic("runtime error: slice bounds out of range [:-10485760]")
}
func (*panicSession) Resolve(context.Context, contracts.DNSQuery) (contracts.DNSAnswer, error) {
	panic("resolve")
}
func (*panicSession) ProbeSMTP(context.Context, contracts.SMTPProbe) (contracts.SMTPResult, error) {
	panic("smtp")
}

// F-03: engines call Net from their own goroutines, out of reach of Run's
// recover. A network-layer panic must come back as an error there, not
// kill the process (in MCP, the whole server).
func TestNetPanicInEngineGoroutine(t *testing.T) {
	a := &App{Registry: NewRegistry(), Sessions: func(SessionOptions) (Session, error) {
		return &panicSession{fakeSession{Fake: nettest.New()}}, nil
	}}
	a.Registry.Register(fakeEngine{spec: spec("web", "map"), run: func(ctx context.Context, in contracts.Input, env contracts.Env) contracts.EngineResult {
		res := contracts.NewResult("web map")
		var errs [3]error
		var wg sync.WaitGroup
		wg.Go(func() { _, errs[0] = env.Net.Fetch(ctx, contracts.HTTPRequest{URL: "https://a.example/"}) })
		wg.Go(func() { _, errs[1] = env.Net.Resolve(ctx, contracts.DNSQuery{Name: "a.example", Type: "A"}) })
		wg.Go(func() { _, errs[2] = env.Net.ProbeSMTP(ctx, contracts.SMTPProbe{Domain: "a.example"}) })
		wg.Wait()
		for i, err := range errs {
			var ne *contracts.NetError
			if !errors.As(err, &ne) || ne.Kind != contracts.ErrUnreachable || !strings.Contains(ne.Msg, "internal network error") {
				t.Errorf("call %d: %v", i, err)
			}
		}
		res.Fail(errs[0])
		return res
	}})
	res := a.Run(context.Background(), []string{"web", "map"}, contracts.Input{}, Options{MCP: true})
	if res.OK || res.ExitCode() != contracts.ExitRuntime || res.Command != "web map" {
		t.Fatalf("result %+v", res)
	}
}
