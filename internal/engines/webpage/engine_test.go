package webpage

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

const seed = "https://example.org/"

func TestPlans(t *testing.T) {
	for _, e := range []Engine{Scrape, Map, Links} {
		spec := e.Spec()
		if err := spec.Validate(); err != nil {
			t.Fatal(err)
		}
		p, err := e.Plan(contracts.Input{Args: spec.Examples[0].Args})
		if err != nil || len(p.Targets) == 0 || p.NetworkRequestsMade != 0 {
			t.Fatalf("%+v %v", p, err)
		}
		if _, err := e.Plan(contracts.Input{Args: map[string]any{"url": "file:/tmp"}}); err == nil {
			t.Fatal("file URL")
		}
	}
}
func TestScrape(t *testing.T) {
	f := nettest.New().AddHTML(seed, `<title>A</title><meta name=author content=Ada><script type="application/ld+json">{"@type":"Person"}</script><body><nav>skip</nav><h2>About</h2><p id="bio">Ada Lovelace</p><a href="/next">next</a><h2>Other</h2><p>after</p>`).
		AddHTML(seed+"shell", `<div id=root></div><script src=x></script>`)
	in := contracts.Input{Args: map[string]any{"url": []string{seed, seed + "shell"}, "ua": "browser", "section": "About", "objective": "Ada", "links": true, "select": map[string]string{"bio": "p#bio"}}}
	res := Scrape.Run(t.Context(), in, f.Env())
	if !res.OK || !res.Partial || res.Count != 1 || res.Sources[1].Status != "blocked" || !strings.Contains(res.Warnings[0], "js_shell") {
		t.Fatalf("%+v", res)
	}
	p := res.Items[0].(contracts.Page)
	if p.Title != "A" || p.Meta["author"] != "Ada" || len(p.JSONLD) != 1 || !strings.Contains(p.Excerpt, "Ada") || strings.Contains(p.Content, "after") || len(p.Links) != 1 || !slices.Equal(p.Selected["bio"], []string{"Ada Lovelace"}) {
		t.Fatalf("%+v", p)
	}
	for _, r := range f.Requests() {
		if r.UA != contracts.UABrowser {
			t.Fatal(r)
		}
	}
	for _, format := range []string{"text", "html", "json"} {
		in.Args["url"] = seed
		in.Args["as"] = format
		res = Scrape.Run(t.Context(), in, f.Env())
		if !res.OK {
			t.Fatal(res.Error)
		}
		p = res.Items[0].(contracts.Page)
		if !strings.Contains(p.Content, "Ada") || format == "json" && !json.Valid([]byte(p.Content)) || format == "html" && !strings.Contains(p.Content, "<p ") {
			t.Fatal(p.Content)
		}
	}
}
func TestRewrites(t *testing.T) {
	cases := []struct{ raw, dest, body, mime, needle string }{
		{"https://github.com/a/b/blob/main/file.go", "https://raw.githubusercontent.com/a/b/main/file.go", "package main", "text/plain", "package main"},
		{"https://arxiv.org/abs/1234.56789", "https://arxiv.org/html/1234.56789", "<h1>Paper</h1>", "text/html", "# Paper"},
		{"https://stackoverflow.com/questions/123/name", "https://api.stackexchange.com/2.3/questions/123?filter=withbody&site=stackoverflow", `{"items":[{"title":"Q","body":"<p>Body</p>"}]}`, "application/json", "Body"},
	}
	for _, tc := range cases {
		f := nettest.New().AddBody(tc.dest, 200, tc.mime, []byte(tc.body))
		in := contracts.Input{Args: map[string]any{"url": tc.raw}}
		plan, err := Scrape.Plan(in)
		if err != nil || plan.Targets[0].Target != tc.dest || plan.Targets[0].Class != "fixed" {
			t.Fatal(plan)
		}
		res := Scrape.Run(t.Context(), in, f.Env())
		if !res.OK || res.Count != 1 || !strings.Contains(res.Items[0].(contracts.Page).Content, tc.needle) {
			t.Fatalf("%+v", res)
		}
	}
}
func TestRefusal(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body, why string
	}{
		{200, "<title>Just a moment...</title>", "challenge"},
		{200, "<h1>Sign in to continue</h1>", "walled"},
		{200, "<div class=cf-turnstile></div>", "challenge"},
		{403, "", "challenge"},
		{429, "", "rate_limited"},
	} {
		f := nettest.New().AddBody(seed, tc.status, "text/html", []byte(tc.body))
		res := Scrape.Run(t.Context(), contracts.Input{Args: map[string]any{"url": seed}}, f.Env())
		if res.OK || res.ExitCode() != 6 || res.Error.StatusCode != tc.status || !strings.Contains(res.Error.Message, tc.why) || len(f.URLs()) != 1 {
			t.Fatalf("%+v %v", res, res.Error)
		}
	}
}
func TestMap(t *testing.T) {
	f := nettest.New().AddHTML(seed+"robots.txt", "User-agent: *\nDisallow: /secret\nSitemap: "+seed+"idx.xml").
		AddHTML(seed+"idx.xml", `<sitemapindex><sitemap><loc>https://example.org/sub.xml</loc></sitemap><sitemap><loc>https://other.org/off.xml</loc></sitemap></sitemapindex>`).
		AddHTML(seed+"sub.xml", `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.org/one</loc></url><url><loc>https://example.org/secret</loc></url></urlset>`).
		AddHTML(seed, `<a href="/one">one</a><a href="/two">two</a><a href="https://example.org.evil.com/other">off</a><a href="/secret">private</a><a href="/skip">skip</a>`).
		AddHTML(seed+"one", `<a href="/">home</a><a href="/three">three</a>`).
		AddHTML(seed+"two", `<a href="/four">four</a>`)
	in := contracts.Input{Args: map[string]any{"url": seed, "exclude": "skip"}}
	res := Map.Run(t.Context(), in, f.Env())
	var urls []string
	for _, it := range res.Items {
		urls = append(urls, it.(contracts.PageLink).URL)
	}
	if !res.OK || res.Partial || !slices.Equal(urls, []string{seed, seed + "one", seed + "two", seed + "three", seed + "four"}) || len(f.URLs()) != 6 {
		t.Fatalf("%+v %#v", res, f.URLs())
	}
	f.Reset()
	in.Args["sitemap-only"] = true
	res = Map.Run(t.Context(), in, f.Env())
	if res.Count != 1 || len(f.URLs()) != 3 {
		t.Fatalf("%+v %v", res, f.URLs())
	}
	f.Reset()
	in.Args["ignore-robots"] = true
	in.Args["include"] = "secret"
	res = Map.Run(t.Context(), in, f.Env())
	if res.Count != 1 || res.Items[0].(contracts.PageLink).URL != seed+"secret" {
		t.Fatal(res)
	}
}
func TestMapRobotsAndRefusal(t *testing.T) {
	// Match the exact product token sent by the transport's UABot.
	f := nettest.New().AddHTML(seed+"robots.txt", "User-agent: wirecall-bot\nDisallow: /private").
		AddBody(seed+"sitemap.xml", 404, "", nil).
		AddHTML(seed, `<a href="/private">do not crawl</a>`)
	input := contracts.Input{Args: map[string]any{"url": seed}}
	res := Map.Run(t.Context(), input, f.Env())
	if !res.OK || res.Count != 1 || slices.Contains(f.URLs(), "GET "+seed+"private") {
		t.Fatalf("%+v %v", res, f.URLs())
	}
	for _, r := range f.Requests() {
		if r.UA != contracts.UABot {
			t.Fatalf("%+v", r)
		}
	}
	// Ignoring directives is not permission to bypass an access challenge.
	f = nettest.New().AddBody(seed+"robots.txt", 429, "", nil)
	input.Args["ignore-robots"] = true
	res = Map.Run(t.Context(), input, f.Env())
	if res.ExitCode() != 6 || len(f.URLs()) != 1 {
		t.Fatalf("%+v %v", res, f.URLs())
	}
}

func TestTruncatedAndPlainText(t *testing.T) {
	f := nettest.New().AddBody(seed, 200, "text/plain", []byte("à\u202eáöð 中文"))
	input := contracts.Input{Args: map[string]any{"url": seed, "as": "text", "max-chars": 3}}
	res := Scrape.Run(t.Context(), input, f.Env())
	if !res.OK || !res.Partial || res.Items[0].(contracts.Page).Content != "àáö" {
		t.Fatalf("%+v", res)
	}
}

func TestLinks(t *testing.T) {
	f := nettest.New().AddHTML(seed, `<nav><a href="/a">A</a></nav><a href="/a#dup">A</a><a href="https://elsewhere.example/">B</a>`).AddBody(seed+"a", 404, "", nil)
	f.OnFetch = func(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
		if r.URL != seed && r.Method != "HEAD" {
			t.Errorf("unexpected request %v", r)
		}
		return nil, nil
	}
	in := contracts.Input{Args: map[string]any{"url": seed, "check": true, "internal": true}}
	res := Links.Run(t.Context(), in, f.Env())
	if !res.OK || res.Count != 1 || res.Items[0].(contracts.PageLink).Status != 404 {
		t.Fatal(res)
	}
	in.Args["internal"] = false
	in.Args["external"] = true
	res = Links.Run(t.Context(), in, f.Env())
	if !res.Partial || res.Count != 1 || len(f.URLs()) != 3 {
		t.Fatal(res, f.URLs())
	}
}

func TestChallengeRequiredAndNormalArticle(t *testing.T) {
	// Positive challenge sets Blocked=challenge_required and fails fast.
	f := nettest.New().AddBody(seed+"cf", 200, "text/html", []byte(`<!doctype html><html><head><title>Just a moment...</title></head><body><div class="cf-turnstile"></div></body></html>`)).
		AddBody(seed+"dd", 200, "text/html", []byte(`<!doctype html><html><body><iframe src="https://geo.captcha-delivery.com/captcha/"></iframe></body></html>`)).
		AddBody(seed+"article", 200, "text/html", []byte(`<!doctype html><html><head><title>Understanding Bot Challenges</title></head><body><article><h1>Understanding Bot Challenges</h1><p>Sites frequently deploy Cloudflare Turnstile, DataDome, PerimeterX, Akamai, AWS WAF, and Imperva CAPTCHA checks to filter automated traffic.</p></article></body></html>`))

	page, err := Read(t.Context(), f, contracts.HTTPRequest{Source: "directed", URL: seed + "cf"}, contracts.Input{})
	if err == nil || page.Blocked != contracts.BlockedChallengeRequired || !strings.Contains(err.Error(), "challenge_required") {
		t.Fatalf("expected challenge_required, got page=%+v err=%v", page, err)
	}
	res := Scrape.Run(t.Context(), contracts.Input{Args: map[string]any{"url": seed + "dd"}}, f.Env())
	if res.OK || res.ExitCode() != contracts.ExitUpstreamRefused || !strings.Contains(res.Error.Message, "challenge_required") || !strings.Contains(res.Error.Message, "datadome") {
		t.Fatalf("expected datadome challenge_required, got %+v %v", res, res.Error)
	}
	// Normal article mentioning Cloudflare/CAPTCHA must succeed.
	res = Scrape.Run(t.Context(), contracts.Input{Args: map[string]any{"url": seed + "article"}}, f.Env())
	if !res.OK || res.Count != 1 {
		t.Fatalf("false positive on normal article: %+v %v", res, res.Error)
	}
	p := res.Items[0].(contracts.Page)
	if p.Blocked != "" || !strings.Contains(p.Content, "Understanding Bot Challenges") {
		t.Fatalf("unexpected article page: %+v", p)
	}
}

func TestScrapeFeedsAndNonFeedXML(t *testing.T) {
	rss := `<?xml version="1.0"?><rss version="2.0"><channel><title>HN</title><link>https://example.org/</link><description>Tech news</description><pubDate>2026-12-17</pubDate><item><title>Story One</title><link>https://example.org/story-1</link><pubDate>2026-12-17</pubDate><description>&lt;p&gt;Great &lt;b&gt;story&lt;/b&gt;&lt;/p&gt;</description></item></channel></rss>`
	atom := `<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Go Blog</title><subtitle>Official blog</subtitle><link rel="alternate" href="https://example.org/blog"/><updated>2026-12-01</updated><entry><title>Go 1.26</title><link href="/blog/go1.26"/><published>2026-12-01</published><summary>Release notes</summary></entry></feed>`
	nonFeed := `<?xml version="1.0"?><note><to>Ada</to><body>Plain XML fallback</body></note>`

	f := nettest.New().
		AddBody(seed+"rss", 200, "application/rss+xml; charset=utf-8", []byte(rss)).
		AddBody(seed+"atom", 200, "application/atom+xml", []byte(atom)).
		AddBody(seed+"note.xml", 200, "application/xml", []byte(nonFeed))

	res := Scrape.Run(t.Context(), contracts.Input{Args: map[string]any{"url": seed + "rss"}}, f.Env())
	if !res.OK || res.Count != 1 {
		t.Fatalf("rss scrape failed: %+v %v", res, res.Error)
	}
	p := res.Items[0].(contracts.Page)
	if p.Title != "HN" || p.Description != "Tech news" || p.Published != "2026-12-17" || len(p.Links) != 2 || !strings.Contains(p.Content, "[Story One](https://example.org/story-1)") || strings.Contains(p.Content, "<rss") {
		t.Fatalf("unexpected rss page: %+v", p)
	}

	res = Scrape.Run(t.Context(), contracts.Input{Args: map[string]any{"url": seed + "atom", "as": "text"}}, f.Env())
	if !res.OK || res.Count != 1 {
		t.Fatalf("atom scrape failed: %+v %v", res, res.Error)
	}
	p = res.Items[0].(contracts.Page)
	if p.Title != "Go Blog" || p.Published != "2026-12-01" || !strings.Contains(p.Content, "Go 1.26") || !strings.Contains(p.Content, "https://example.org/blog/go1.26") {
		t.Fatalf("unexpected atom page: %+v", p)
	}

	res = Scrape.Run(t.Context(), contracts.Input{Args: map[string]any{"url": seed + "note.xml"}}, f.Env())
	if !res.OK || res.Count != 1 {
		t.Fatalf("non-feed xml failed: %+v %v", res, res.Error)
	}
	p = res.Items[0].(contracts.Page)
	if !strings.Contains(p.Content, "Plain XML fallback") {
		t.Fatalf("expected raw XML fallback, got: %+v", p)
	}
}
