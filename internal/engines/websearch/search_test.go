package websearch

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

const feed = `<rss><channel><item><title>Ada Lovelace</title><link>https://example.org/ada?utm_source=bing</link><description>English &amp; maths</description><pubDate>1843</pubDate></item><item><title>Off site</title><link>https://notexample.org/</link></item></channel></rss>`

func TestSearch(t *testing.T) {
	e := Engine{}
	spec := e.Spec()
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := e.Plan(contracts.Input{Args: spec.Examples[0].Args})
	if err != nil || plan.NetworkRequestsMade != 0 || len(plan.Targets) < 3 {
		t.Fatal(plan, err)
	}
	f := nettest.New().AddHTML(bing+"/search?format=rss&q=Ada", feed).
		AddBody(ddg+"/html/?q=Ada", 202, "text/html", []byte("anomaly.js")).
		AddJSON(wiki+"/w/api.php?action=query&format=json&list=search&srlimit=10&srsearch=Ada", `{"query":{"search":[{"title":"Ada Lovelace","snippet":"a <b>writer</b>"}]}}`).
		AddHTML("https://example.org/ada?utm_source=bing", "<body><p>British mathematician</p><script>evil</script></body>")
	env := contracts.Env{Net: f, Search: &Searcher{Net: f}}
	in := contracts.Input{Args: map[string]any{"query": "Ada", "objective": "mathematician"}, Read: 1}
	res := e.Run(t.Context(), in, env)
	if !res.OK || !res.Partial || res.Count != 3 || len(res.Sources) != 3 || res.Sources[1].Status != "blocked" {
		t.Fatalf("%+v %v", res, f.URLs())
	}
	h := res.Items[0].(contracts.SearchHit)
	if h.URL != "https://example.org/ada" || h.Excerpt != "British mathematician" || h.Published != "1843" || h.Snippet != "English & maths" {
		t.Fatalf("%+v", h)
	}
	if len(f.URLs()) != 4 || f.Requests()[3].Source != "discovered" {
		t.Fatal(f.URLs())
	}
}
func TestSiteAndDDG(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
		u, err := url.Parse(r.URL)
		if err != nil || u.Query().Get("q") != "site:example.org Ada" {
			t.Errorf("bad query %s", r.URL)
		}
		body := feed
		if r.Source == "index.ddg" {
			body = `<div class="result"><a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.org%2Fada">Ada</a><div class="result__snippet">Mathematician and computer scientist</div></div>`
		}
		return &contracts.HTTPResponse{Status: 200, Body: []byte(body)}, nil
	}
	s := Searcher{Net: f}
	hits, err := s.Search(t.Context(), contracts.SearchQuery{Query: "Ada", Site: "example.org"})
	if err != nil || len(hits) != 1 || len(hits[0].Engines) != 2 || !strings.Contains(hits[0].Snippet, "computer") || len(f.URLs()) != 2 {
		t.Fatalf("%v %v %v", hits, err, f.URLs())
	}
}
func TestSiteFallbackAfterChallenge(t *testing.T) {
	for _, tc := range []struct {
		site, words, url string
		status           int
	}{
		{"linkedin.com/in", "Ada Lovelace linkedin", "https://www.linkedin.com/in/adalovelace", 202},
		{"reddit.com", "Ada Lovelace reddit", "https://old.reddit.com/r/example", 403},
	} {
		q := "site:" + tc.site + " Ada Lovelace"
		f := nettest.New().AddBody(ddg+"/html/?q="+url.QueryEscape(q), tc.status, "text/html", nil).
			AddHTML(bing+"/search?format=rss&q="+url.QueryEscape(q), feed).
			AddHTML(bing+"/search?format=rss&q="+url.QueryEscape(tc.words),
				`<rss><channel><item><link>https://www.linkedin.com/inside/x</link></item><item><link>https://reddit.com.evil.org/r/example</link></item><item><link>`+tc.url+`</link></item></channel></rss>`)
		s := Searcher{Net: f}
		hits, err := s.Search(t.Context(), contracts.SearchQuery{Query: q})
		if err != nil || len(hits) != 1 || hits[0].URL != tc.url || len(f.URLs()) != 3 {
			t.Fatal(hits, err, f.URLs())
		}
		f.Reset()
		if _, err := s.Search(t.Context(), contracts.SearchQuery{Query: q, Engines: []string{"ddg"}}); err == nil || len(f.URLs()) != 1 {
			t.Fatal(err, f.URLs())
		}
	}
}

func TestBlockedIndexDoesNotEraseSuccessfulEmptySearch(t *testing.T) {
	f := nettest.New().AddHTML(bing+"/search?format=rss&q=absent", "<rss><channel/></rss>").
		AddBody(ddg+"/html/?q=absent", 403, "text/html", nil)
	s := Searcher{Net: f}
	hits, err := s.Search(t.Context(), contracts.SearchQuery{Query: "absent", Engines: []string{"bing", "ddg"}})
	if err != nil || len(hits) != 0 {
		t.Fatal(hits, err)
	}
	rep, err := s.SearchDetailed(t.Context(), contracts.SearchQuery{Query: "absent", Engines: []string{"bing", "ddg"}})
	if err != nil || len(rep.Sources) != 2 || rep.Sources[0].Status != contracts.SourceEmpty || rep.Sources[1].Status != contracts.SourceBlocked || len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "index.ddg") {
		t.Fatalf("expected partial search report, got %+v err=%v", rep, err)
	}
}

func TestRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		kind   contracts.NetErrKind
	}{
		{202, "", contracts.ErrChallenge}, {403, "", contracts.ErrChallenge}, {200, "anomaly-modal", contracts.ErrChallenge}, {429, "", contracts.ErrRateLimited},
	} {
		f := nettest.New().AddBody(ddg+"/html/?q=abc", tc.status, "text/html", []byte(tc.body))
		s := Searcher{Net: f}
		_, err := s.Search(t.Context(), contracts.SearchQuery{Query: "abc", Engines: []string{"ddg"}})
		var n *contracts.NetError
		if !errors.As(err, &n) || n.Kind != tc.kind || n.Status != tc.status || len(f.URLs()) != 1 {
			t.Fatal(err)
		}
	}
}
func TestConcurrentAndNoPublicFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	bingStarted, newsStarted := make(chan struct{}), make(chan struct{})
	f := nettest.New()
	f.OnFetch = func(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
		signal, wait := bingStarted, newsStarted
		if r.Source == "index.news" {
			signal, wait = newsStarted, bingStarted
		}
		close(signal)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
			return &contracts.HTTPResponse{Status: 200, Body: []byte(feed)}, nil
		}
	}
	s := Searcher{Net: f}
	hits, err := s.Search(ctx, contracts.SearchQuery{Query: "Ada", Engines: []string{"bing", "news"}})
	if err != nil || len(hits) == 0 || len(hits[0].Engines) != 2 {
		t.Fatalf("%v %v", hits, err)
	}
	f = nettest.New()
	s = Searcher{Net: f, Kind: "ax0s", BaseURL: "http://localhost:8890"}
	if _, err = s.Search(ctx, contracts.SearchQuery{Query: "Ada"}); err == nil || len(f.URLs()) != 1 || f.Requests()[0].Source != "local" {
		t.Fatal("unexpected fallback", f.URLs())
	}
}

func TestDegradedLocal(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(context.Context, contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
		return &contracts.HTTPResponse{Status: 200, Body: []byte(`{"queries":[{"outcome":"degraded","results":[{"title":"Lab","url":"https://lab.example/"}]}]}`)}, nil
	}
	s := &Searcher{Net: f, BaseURL: "http://localhost:8888", Kind: "ax0s"}
	rep, err := s.SearchDetailed(t.Context(), contracts.SearchQuery{Query: "Lab"})
	if err != nil || len(rep.Hits) != 1 || len(rep.Warnings) != 1 || rep.Sources[0].Status != contracts.SourceOK {
		t.Fatal(rep, err)
	}
	r := (Engine{}).Run(t.Context(), contracts.Input{Args: map[string]any{"query": "Lab"}}, contracts.Env{Search: s})
	if !r.OK || !r.Partial || r.Count != 1 || len(r.Warnings) != 1 || r.Sources[0].Reason == "" {
		t.Fatal(r)
	}
}

func TestBackend(t *testing.T) {
	for _, kind := range []string{"searxng", "ax0s"} {
		f := nettest.New()
		const base = "http://localhost:8888/base"
		f.OnFetch = func(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
			if r.Source != "local" {
				t.Errorf("unexpected external request %+v", r)
			}
			body := `{"results":[{"url":"https://x.example/","title":"Ada","content":"A scientist"}]}`
			if kind == "ax0s" {
				var req struct{ Queries []string }
				if r.Method != "POST" || r.URL != base+"/v1/search" || json.Unmarshal(r.Body, &req) != nil || len(req.Queries) != 1 || req.Queries[0] != "Ada" {
					t.Errorf("bad ax0s request: %+v", r)
				}
				body = `{"queries":[` + body + `]}`
			} else if r.Method != "GET" || r.URL != base+"/search?format=json&q=Ada" {
				t.Errorf("bad searxng request: %+v", r)
			}
			return &contracts.HTTPResponse{Status: 200, Body: []byte(body)}, nil
		}
		s := Searcher{Net: f, BaseURL: base, Kind: kind}
		hits, err := s.Search(t.Context(), contracts.SearchQuery{Query: "Ada"})
		if err != nil || len(hits) != 1 || hits[0].Snippet != "A scientist" || len(f.URLs()) != 1 {
			t.Fatal(hits, err, f.URLs())
		}
	}
}
