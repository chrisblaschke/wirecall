package people

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func TestExamples(t *testing.T) {
	for _, kind := range []string{"find", "enrich"} {
		e := Engine{Kind: kind}
		s := e.Spec()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		p, err := e.Plan(c.Input{Args: s.Examples[0].Args})
		if err != nil || p.NetworkRequestsMade != 0 || len(p.Targets) == 0 {
			t.Fatal(p, err)
		}
	}
}

func TestProfileAndAPIRefusals(t *testing.T) {
	const u = "https://example.org/person"
	f := nettest.New().AddHTML(u, "<title>Sign in</title><h1>Account</h1>")
	if got, err := site(t.Context(), f, "directed", u, false); len(got) != 0 || err == nil || c.ErrorFrom(err).ExitCode != c.ExitUpstreamRefused {
		t.Fatal(got, err)
	}
	body := []byte(`{"name":"How to verify you are human with cf-turnstile"}`)
	f.AddBody(u, 200, "", body)
	var p c.Person
	if err := get(t.Context(), f, "api", u, &p); err != nil || p.Name == "" {
		t.Fatal(p, err)
	}
	f.AddResponse("GET", u, &c.HTTPResponse{Body: body, Header: map[string][]string{"Cf-Mitigated": {"challenge"}}})
	if err := get(t.Context(), f, "api", u, &p); err == nil || c.ErrorFrom(err).ExitCode != c.ExitUpstreamRefused {
		t.Fatal(err)
	}
}

func TestSiteSubjectAndTeamCards(t *testing.T) {
	const u = "https://example.org/team"
	f := nettest.New().AddHTML(u, `<h1>李</h1><script type="application/ld+json">{"@graph":[
	{"@type":"Person","name":"Author","@id":"#author","url":"/authors/editor"},
	{"@type":"Article","author":{"@id":"#author"}},
	{"@type":["https://schema.org/Person"],"name":"李","worksFor":{"@id":"#lab"}},
	{"@id":"#lab","name":"Lab"}
	]}</script><article><h2>News and updates</h2><p>Latest events</p></article>
	<article class="member"><h3>A</h3><p>Guest</p></article><article><h3>B</h3><span class="role">Director</span></article>
	<article><h3>C</h3><a href="https://github.com/user">Code</a></article>`)
	if got, err := site(t.Context(), f, "directed", u, false); err != nil || len(got) != 1 || got[0].Name != "李" || got[0].Company != "Lab" {
		t.Fatal(got, err)
	}
	if got, err := site(t.Context(), f, "directed", u, true); err != nil || len(got) != 5 || got[2].Name != "A" || got[3].Name != "B" || got[4].Name != "C" {
		t.Fatal(got, err)
	}
}

func TestFindAllFailedEmptyAndOptional(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(_ context.Context, q c.HTTPRequest) (*c.HTTPResponse, error) {
		if q.Source == gh.ID {
			return nil, c.PolicyError("blocked by policy")
		}
		return nil, nil
	}
	e := Engine{Kind: "find"}
	in := c.Input{Args: map[string]any{"name": "Ada"}, Sources: []string{gh.ID, oa.ID}}
	if r := e.Run(t.Context(), in, f.Env()); r.ExitCode() != c.ExitPolicy || len(r.Sources) != 2 || f.Count("search") != 0 {
		t.Fatal(r)
	}
	in.Sources = []string{oa.ID}
	f.AddJSON(alex+"/authors?search=Ada&per-page=10", `{"results":[]}`)
	if r := e.Run(t.Context(), in, f.Env()); !r.OK || r.Partial || r.Count != 0 || len(r.Sources) != 1 || r.Sources[0].Status != c.SourceEmpty {
		t.Fatal(r)
	}
	f.AddHTML("https://example.org/bio", "<h1>Kim</h1>")
	in.Args = map[string]any{"target": "https://example.org/bio"}
	if r := (Engine{Kind: "enrich"}).Run(t.Context(), in, f.Env()); !r.OK || !r.Partial || r.Count != 1 || r.Items[0].(c.Person).Name != "Kim" {
		t.Fatal(r)
	}
}

func TestFind(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(_ context.Context, r c.HTTPRequest) (*c.HTTPResponse, error) {
		var body string
		switch r.Source {
		case gh.ID:
			body = `{"items":[{"login":"ada","name":"Ada Doe","company":"Acme","html_url":"https://github.com/ada"}]}`
		case wd.ID:
			body = `{"search":[]}`
		case oc.ID:
			body = `{"expanded-result":[{"orcid-id":"123","given-names":"Ada","family-names":"Doe","institution-name":["College"]}]}`
		case oa.ID:
			body = `{"results":[{"id":"A1","display_name":"Ada Doe","orcid":"https://orcid.org/123","last_known_institutions":[{"display_name":"College"}]}]}`
		default:
			return nil, nil
		}
		return &c.HTTPResponse{Status: 200, Body: []byte(body)}, nil
	}
	f.AddHTML("https://acme.example/about", "").AddHTML("https://acme.example/team", `<article class="team-member"><h3>Ada Doe</h3><p>Engineer</p><a href="https://github.com/ada">github</a><a href="https://www.linkedin.com/in/ada">LinkedIn</a></article>`)
	f.AddSearch("site:linkedin.com/in Ada Doe Acme acme.example", c.SearchHit{URL: linkedin + "/in/ada", Engine: "bing", Title: "Ada Doe - Developer - Acme | LinkedIn"})
	in := c.Input{Args: map[string]any{"name": "Ada Doe", "company": "Acme", "domain": "acme.example"}}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if r.Count != 2 || f.Count("search") != 1 || f.Count("http") != 6 {
		t.Fatal(r)
	}
	a, b := r.Items[0].(c.Person), r.Items[1].(c.Person)
	if a.Name != "Ada Doe" || a.Company != "Acme" || a.LinkedInURL != linkedin+"/in/ada" || a.Profiles["github"] == "" || a.Confidence <= b.Confidence || b.Company != "College" || b.Profiles["orcid"] == "" {
		t.Fatalf("%+v %+v", a, b)
	}
	for _, title := range []string{"Engineer", "Developer"} {
		if !slices.ContainsFunc(a.Evidence, func(ev c.Evidence) bool { return ev.Value == title && ev.Field == "title" && ev.URL != "" }) {
			t.Fatal(a)
		}
	}
	in.NoIndex = true
	f.Reset()
	(Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if f.Count("search") != 0 {
		t.Fatal("index not disabled")
	}
}

func TestFindDoesNotTrustGitHubEmployer(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(_ context.Context, r c.HTTPRequest) (*c.HTTPResponse, error) {
		body := `{"search":[{"id":"Q1"}]}`
		switch {
		case r.Source == gh.ID:
			body = `{"items":[{"login":"impersonator","name":"Satya Nadella","company":"@Microsoft"}]}`
		case strings.Contains(r.URL, "ids=Q1"):
			body = `{"entities":{"Q1":{"labels":{"en":{"value":"Satya Nadella"}},"claims":{
				"P6634":[{"mainsnak":{"datavalue":{"value":"satyanadella"}}}],
				"P108":[{"mainsnak":{"datavalue":{"value":{"id":"Q2"}}}}]}}}}`
		case strings.Contains(r.URL, "ids=Q2"):
			body = `{"entities":{"Q2":{"labels":{"en":{"value":"Microsoft"}}}}}`
		}
		return &c.HTTPResponse{Status: 200, Body: []byte(body)}, nil
	}
	in := c.Input{Args: map[string]any{"name": "Satya Nadella", "company": "Microsoft"}, Sources: []string{gh.ID, wd.ID}, NoIndex: true}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if r.Count != 2 {
		t.Fatal(r)
	}
	real, other := r.Items[0].(c.Person), r.Items[1].(c.Person)
	if real.LinkedInURL == "" || real.Company != "Microsoft" || real.Profiles["github"] != "" || other.LinkedInURL != "" || other.Confidence > .55 || other.Profiles["github"] == "" || len(other.Evidence) == 0 {
		t.Fatal(real, other)
	}
	for _, ev := range other.Evidence {
		if ev.Source != "github" {
			t.Fatal(ev)
		}
	}
}

func TestWikidataGitHubClaim(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(_ context.Context, r c.HTTPRequest) (*c.HTTPResponse, error) {
		body := `{"search":[{"id":"Q1"}]}`
		switch {
		case r.Source == gh.ID:
			body = `{"items":[{"login":"Ada","name":"A. Doe"}]}`
		case strings.Contains(r.URL, "ids=Q1"):
			body = `{"entities":{"Q1":{"labels":{"en":{"value":"Ada Doe"}},"claims":{
				"P6634":[{"mainsnak":{"datavalue":{"value":"ada-doe"}}}],
				"P2037":[{"mainsnak":{"datavalue":{"value":"ada"}}}]}}}}`
		}
		return &c.HTTPResponse{Status: 200, Body: []byte(body)}, nil
	}
	in := c.Input{Args: map[string]any{"name": "Ada Doe"}, Sources: []string{gh.ID, wd.ID}, NoIndex: true}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if r.Count != 1 {
		t.Fatal(r)
	}
	p := r.Items[0].(c.Person)
	if p.LinkedInURL == "" || !slices.ContainsFunc(p.Evidence, func(ev c.Evidence) bool { return ev.Source == gh.ID }) {
		t.Fatal(p)
	}
}

func TestFindDoesNotTrustGitHubBlog(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(_ context.Context, r c.HTTPRequest) (*c.HTTPResponse, error) {
		body := `{"search":[{"id":"Q1"}]}`
		switch {
		case r.Source == gh.ID:
			body = `{"items":[{"login":"evil","name":"Ada Doe","blog":"https://ada.example/","email":"evil@attacker.example"}]}`
		case strings.Contains(r.URL, "ids=Q1"):
			body = `{"entities":{"Q1":{"labels":{"en":{"value":"Ada Doe"}},"claims":{
				"P6634":[{"mainsnak":{"datavalue":{"value":"ada-doe"}}}],
				"P856":[{"mainsnak":{"datavalue":{"value":"https://ada.example/"}}}]}}}}`
		}
		return &c.HTTPResponse{Status: 200, Body: []byte(body)}, nil
	}
	in := c.Input{Args: map[string]any{"name": "Ada Doe"}, Sources: []string{gh.ID, wd.ID}, NoIndex: true}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if r.Count != 2 {
		t.Fatalf("expected 2 unmerged records, got %d: %+v", r.Count, r.Items)
	}
	a, b := r.Items[0].(c.Person), r.Items[1].(c.Person)
	if a.LinkedInURL == "" || a.Profiles["github"] != "" || len(a.Emails) != 0 || b.LinkedInURL != "" || b.Profiles["github"] == "" {
		t.Fatalf("unexpected merge: %+v %+v", a, b)
	}
}

func TestIdentityKeys(t *testing.T) {
	for _, tt := range []struct {
		a, b c.Person
		want bool
	}{
		{c.Person{Website: "http://www.ada.example/"}, c.Person{Website: "https://ada.example"}, false},
		{c.Person{SameAs: []string{"https://www.linkedin.com/in/ada"}}, c.Person{LinkedInURL: "https://linkedin.com/in/ada/"}, true},
		{c.Person{Profiles: map[string]string{"github": "https://github.com/ADA"}}, c.Person{SameAs: []string{"https://github.com/ada/"}}, true},
		{c.Person{Profiles: map[string]string{"openalex": "A1"}}, c.Person{Profiles: map[string]string{"openalex": "A1"}}, true},
		{c.Person{Emails: []string{"x@example.org"}}, c.Person{Emails: []string{"x@example.org"}}, false},
	} {
		if matches(tt.a, tt.b) != tt.want || matches(tt.b, tt.a) != tt.want {
			t.Fatal(tt)
		}
	}
}

func TestGitHubEnrich(t *testing.T) {
	f := nettest.New().AddJSON(github+"/users/ada", `{"login":"ada","name":"Ada Doe","blog":"https://ada.example/","twitter_username":"ada"}`).
		AddJSON(github+"/users/ada/events/public", `[{"type":"PushEvent","actor":{"login":"ada"},"payload":{"commits":[{"author":{"name":"Ada Doe","email":"ada@example.org"}},{"author":{"name":"Other","email":"other@example.org"}}]}}]`).
		AddJSON(github+"/users/ada/repos", `[{"name":"project","owner":{"login":"ada"}}]`).
		AddJSON(github+"/repos/ada/project/commits?author=ada&per_page=5", `[{"author":{"login":"ada"},"commit":{"author":{"name":"Ada Doe","email":"ada@work.example"}}}]`).
		AddJSON(keybase+"/_/api/1.0/user/lookup.json?github=ada", `{"them":[{"basics":{"username":"ada1"},"proofs_summary":{"all":[{"proof_type":"github","nametag":"ada","service_url":"https://github.com/ada"}]}}]}`).
		AddHTML("https://ada.example/", `<h1>Ada Doe</h1><a rel="me" href="https://www.linkedin.com/in/ada">LinkedIn</a>`).
		AddHTML(linkedin+"/in/ada", `<script type="application/ld+json">{"@type":"Person","name":"Ada Doe","jobTitle":"Analyst"}</script>`)
	in := c.Input{Args: map[string]any{"target": "github:ada", "deep": true}, Sources: []string{gh.ID, kb.ID, ln.ID}}
	r := (Engine{Kind: "enrich"}).Run(t.Context(), in, f.Env())
	if !r.OK || r.Count != 1 {
		t.Fatal(r)
	}
	p := r.Items[0].(c.Person)
	if p.Title != "Analyst" || p.Profiles["x"] == "" || p.Profiles["keybase"] == "" || !slices.Equal(p.Emails, []string{"ada@example.org", "ada@work.example"}) {
		t.Fatal(p)
	}
}
func TestGravatar(t *testing.T) {
	u := fmt.Sprintf("%s/v3/profiles/%x", avatar, sha256.Sum256([]byte("ada@example.org")))
	f := nettest.New().AddJSON(u, `{"display_name":"Ada","profile_url":"https://gravatar.com/ada","verified_accounts":[{"url":"https://github.com/ada"}]}`)
	in := c.Input{Args: map[string]any{"target": "Ada@example.org"}, Sources: []string{gv.ID}}
	r := (Engine{Kind: "enrich"}).Run(t.Context(), in, f.Env())
	if r.Count != 1 || r.Items[0].(c.Person).Profiles["github"] == "" || len(r.Items[0].(c.Person).Emails) != 0 || len(f.Requests()) != 1 || strings.Contains(f.Requests()[0].URL, "@") {
		t.Fatal(r)
	}
}

func TestFindSurfacesPartialIndexWarnings(t *testing.T) {
	f := nettest.New().AddSearchReport("site:linkedin.com/in Satya Nadella", c.SearchReport{
		Hits: []c.SearchHit{{Title: "Satya Nadella - CEO | LinkedIn", URL: linkedin + "/in/satyanadella", Engine: "bing"}},
		Sources: []c.SourceStatus{
			{ID: "index.bing", Status: c.SourceOK, Items: 1},
			{ID: "index.ddg", Status: c.SourceBlocked, Reason: "challenge: challenge_required (HTTP 403)"},
		},
		Warnings: []string{"index.ddg: challenge: challenge_required (HTTP 403)"},
	})
	in := c.Input{Args: map[string]any{"query": "Satya Nadella"}, Sources: []string{"index.bing", "index.ddg"}}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if !r.OK || !r.Partial || r.Count != 1 {
		t.Fatalf("expected partial ok result, got %+v", r)
	}
	var sawBing, sawDDG bool
	for _, s := range r.Sources {
		if s.ID == "index.bing" && s.Status == c.SourceOK {
			sawBing = true
		}
		if s.ID == "index.ddg" && s.Status == c.SourceBlocked {
			sawDDG = true
		}
	}
	if !sawBing || !sawDDG || len(r.Warnings) == 0 || !strings.Contains(r.Warnings[0], "index.ddg") {
		t.Fatalf("expected per-engine sources and ddg warning, got sources=%+v warnings=%+v", r.Sources, r.Warnings)
	}
}

func TestSiteChallengeOnErrorStatus(t *testing.T) {
	cf := []byte(`<html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure /cdn-cgi/challenge-platform</body></html>`)
	for _, status := range []int{403, 503} {
		f := nettest.New().AddBody("https://example.org/jane", status, "text/html", cf)
		in := c.Input{Args: map[string]any{"target": "https://example.org/jane"}}
		r := (Engine{Kind: "enrich"}).Run(t.Context(), in, f.Env())
		if r.OK || r.ExitCode() != c.ExitUpstreamRefused {
			t.Fatalf("status %d: expected ExitUpstreamRefused, got %+v", status, r)
		}
		if len(r.Sources) == 0 || r.Sources[0].Status != c.SourceBlocked {
			t.Fatalf("status %d: expected SourceBlocked, got %+v", status, r.Sources)
		}
	}
}
