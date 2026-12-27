package linkedin

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func TestExamples(t *testing.T) {
	for _, kind := range []string{"profile", "company", "job", "jobs", "search"} {
		e := Engine{Kind: kind}
		s := e.Spec()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		p, err := e.Plan(c.Input{Args: s.Examples[0].Args})
		if err != nil || len(p.Targets) == 0 || p.NetworkRequestsMade != 0 {
			t.Fatal(kind, p, err)
		}
	}
}

func TestReferencedProfileAndCompany(t *testing.T) {
	const graph = `<script type="application/ld+json">{"@graph":[
	{"@type":"Person","name":"Writer","url":"https://www.linkedin.com/in/author"},
	{"@type":["Thing","https://schema.org/Person"],"name":"Ada","sameAs":["http://linkedin.com/in/ada/"],"worksFor":{"@id":"#role"}},
	{"@id":"#role","roleName":"Programmer","worksFor":{"@id":"#lab"}},
	{"@type":"Organization","name":"Publisher"},
	{"@type":"Corporation","@id":"#lab","name":"Lab","sameAs":"https://www.linkedin.com/company/lab","address":{"@id":"#place"},"logo":{"@id":"#logo"}},
	{"@id":"#place","addressLocality":"London"},{"@id":"#logo","name":"Logo","url":"https://lab.example/logo"}
	]}</script>`
	f := nettest.New().AddHTML(origin+"/in/ada", graph).AddHTML(origin+"/company/lab", graph)
	run := func(kind, target string) any {
		r := (Engine{Kind: kind}).Run(t.Context(), c.Input{Args: map[string]any{"target": target}}, f.Env())
		if !r.OK || r.Count != 1 {
			t.Fatal(r)
		}
		return r.Items[0]
	}
	if p := run("profile", "ada").(c.Person); p.Name != "Ada" || p.Company != "Lab" || p.Title != "Programmer" {
		t.Fatal(p)
	}
	if o := run("company", "lab").(c.Company); o.Name != "Lab" || o.Headquarters != "London" || o.LogoURL != "https://lab.example/logo" {
		t.Fatal(o)
	}
}

func TestSearchEligibilityAndWikiStatus(t *testing.T) {
	f := nettest.New()
	e := Engine{Kind: "search"}
	in := c.Input{Args: map[string]any{"query": "Ada", "kind": "posts"}, Sources: []string{"wikidata"}}
	if r := e.Run(t.Context(), in, f.Env()); r.ExitCode() != c.ExitUsage || len(f.Calls()) != 0 {
		t.Fatal(r)
	}
	in.Args["kind"] = "people"
	f.OnFetch = wikiFixture
	if r := e.Run(t.Context(), in, f.Env()); !r.OK || r.Partial || len(r.Sources) != 1 || r.Sources[0].ID != "wikidata" || r.Sources[0].Status != c.SourceOK {
		t.Fatal(r)
	}
}

func TestProfile(t *testing.T) {
	u := origin + "/in/ada"
	for _, input := range []string{"ada", "in/ada", u + "/"} {
		f := nettest.New().AddHTML(u, `<meta property="og:title" content="Ada Lovelace - Analyst - Analytical Engines | LinkedIn"><script type="application/ld+json">{"@graph":[{"@type":"WebPage"},{"@type":"Person","givenName":"Ada","familyName":"Lovelace","url":"https://www.linkedin.com/in/ada-lovelace","worksFor":[{"@type":"OrganizationRole","roleName":"Analyst","worksFor":{"name":"Analytical Engines"},"startDate":"1842-08-01"}],"alumniOf":{"name":"Math Academy"}}]}</script>
 <h1>Ada</h1><div class="headline">Computing</div><div class="location">London</div><span>2,301 followers</span>
 <section id="experience"><ul><li><h3>Analyst</h3><h4>Analytical Engines</h4><time>1843</time></li><li><h3>Writer</h3><h4>Press</h4></li></ul></section>
 <section id="education"><ul><li><h3>Math Academy</h3><h4>Math</h4></li></ul></section>`)
		r := (Engine{Kind: "profile"}).Run(t.Context(), c.Input{Args: map[string]any{"target": input}}, f.Env())
		if !r.OK || r.Count != 1 || len(f.Calls()) != 1 || f.Requests()[0].UA != c.UABrowser {
			t.Fatal(r, f.Calls())
		}
		p := r.Items[0].(c.Person)
		if p.LinkedInURL != origin+"/in/ada-lovelace" || p.Name != "Ada Lovelace" || p.Title != "Analyst" || p.Company != "Analytical Engines" || p.Followers != 2301 || p.Location != "London" || len(p.Experience) != 2 || p.Experience[0].Start != "1842-08" || p.Education[0].Degree != "Math" {
			t.Fatalf("%+v", p)
		}
		if !slices.ContainsFunc(p.Evidence, func(ev c.Evidence) bool {
			return ev.Field == "experience[0].start" && ev.Method == c.MethodJSONLD && ev.URL == u
		}) {
			t.Fatal(p.Evidence)
		}
	}
}

func TestRefusal(t *testing.T) {
	for _, status := range []int{429, 999, 200} {
		u := origin + "/in/ada"
		f := nettest.New().AddBody(u, status, "text/html", []byte("<title>Sign In | LinkedIn</title>")).AddSearch("site:linkedin.com/in/ada", c.SearchHit{URL: u + "/?trk=test", Title: "Ada - Engineer - Engines | LinkedIn", Engine: "ddg"})
		e := Engine{Kind: "profile"}
		in := c.Input{Args: map[string]any{"target": "ada", "no-fallback": true}}
		r := e.Run(t.Context(), in, f.Env())
		if r.ExitCode() != 6 || len(f.Calls()) != 1 {
			t.Fatal(status, r)
		}
		in.Args["no-fallback"] = false
		r = e.Run(t.Context(), in, f.Env())
		if r.Count != 1 || !r.Partial || !r.OK || r.Items[0].(c.Person).Company != "Engines" || len(r.Warnings) == 0 {
			t.Fatal(status, r)
		}
	}
}

func TestLookupStopsOnRefusal(t *testing.T) {
	for _, tt := range []struct {
		kind, path string
		status     int
		fallback   bool
	}{
		{"profile", "in", 429, false},
		{"company", "company", 999, true},
	} {
		base := origin + "/" + tt.path + "/"
		f := nettest.New().AddBody(base+"first", tt.status, "", nil).
			AddHTML(base+"second", "<h1>Second</h1>")
		in := c.Input{Args: map[string]any{"target": []string{"first", "second"}, "no-fallback": !tt.fallback}}
		if tt.fallback {
			in.Sources = []string{company.ID, "index.ddg"}
			f.AddSearch("site:linkedin.com/company/first", c.SearchHit{URL: base + "first", Title: "First | LinkedIn", Engine: "ddg"})
		}
		r := (Engine{Kind: tt.kind}).Run(t.Context(), in, f.Env())
		if !slices.Equal(f.URLs(), []string{"GET " + base + "first"}) || !r.Partial || len(r.Warnings) == 0 {
			t.Errorf("%s: calls %v, result %+v", tt.kind, f.URLs(), r)
		}
		if tt.fallback {
			if !r.OK || r.Count != 1 || r.Items[0].(c.Company).Name != "First" {
				t.Fatal(r)
			}
		} else if r.ExitCode() != c.ExitUpstreamRefused {
			t.Fatal(r)
		}
	}
}

func TestLookupKeepsResultsBeforeRefusal(t *testing.T) {
	base := origin + "/in/"
	f := nettest.New().AddBody(base+"missing", 404, "", nil).
		AddHTML(base+"found", "<h1>Found</h1>").
		AddBody(base+"blocked", 403, "", nil)
	in := c.Input{Args: map[string]any{"target": []string{"missing", "found", "blocked", "later"}, "no-fallback": true}}
	r := (Engine{Kind: "profile"}).Run(t.Context(), in, f.Env())
	if !r.OK || !r.Partial || r.Count != 1 || r.Items[0].(c.Person).Name != "Found" ||
		!slices.Equal(f.URLs(), []string{"GET " + base + "missing", "GET " + base + "found", "GET " + base + "blocked"}) {
		t.Fatal(r, f.URLs())
	}
}

func wikiFixture(ctx context.Context, r c.HTTPRequest) (*c.HTTPResponse, error) {
	if r.Source != "wikidata" {
		return nil, nil
	}
	u, _ := url.Parse(r.URL)
	body := `{"search":[{"id":"Q1"}]}`
	switch u.Query().Get("action") {
	case "query":
		body = `{"query":{"search":[{"title":"Q1"}]}}`
	case "wbgetentities":
		body = `{"entities":{"Q1":{"labels":{"en":{"value":"Ada"}},"claims":{"P6634":[{"mainsnak":{"datavalue":{"value":"ada"}}}],"P4264":[{"mainsnak":{"datavalue":{"value":"ada-inc"}}}],"P856":[{"mainsnak":{"datavalue":{"value":"https://ada.example"}}}],"P108":[{"mainsnak":{"datavalue":{"value":{"id":"Q2"}}}}]}},"Q2":{"labels":{"en":{"value":"Engines"}}}}}`
	}
	return &c.HTTPResponse{Status: 200, Body: []byte(body)}, nil
}
func TestSearchAndWikidata(t *testing.T) {
	f := nettest.New()
	f.OnFetch = wikiFixture
	for _, kind := range []string{"people", "companies"} {
		path := "in"
		if kind == "companies" {
			path = "company"
		}
		f.AddSearch("site:linkedin.com/"+path+" Ada",
			c.SearchHit{URL: "https://linkedin.com.evil.example/in/ada"},
			c.SearchHit{URL: "https://linkedin.com/jobs/view/1"},
			c.SearchHit{URL: "https://linkedin.com/in/ada/details"},
			c.SearchHit{URL: "https://linkedin.com/in/ada", Title: "Ada - Engineer - Engines | LinkedIn"},
			c.SearchHit{URL: "https://www.linkedin.com/in/ada/?trk=x"})
		r := (Engine{Kind: "search"}).Run(t.Context(), c.Input{Args: map[string]any{"query": "Ada", "kind": kind}}, f.Env())
		if r.Count != 1 {
			t.Fatalf("%+v", r)
		}
		if kind == "people" {
			p := r.Items[0].(c.Person)
			if p.LinkedInURL != origin+"/in/ada" || p.Title != "Engineer" || p.Company != "Engines" {
				t.Fatal(p)
			}
		} else if r.Items[0].(c.Company).LinkedInURL != origin+"/company/ada-inc" {
			t.Fatal(r)
		}
	}
}

func TestSearchCompanyFilterUsesCleanWikidataName(t *testing.T) {
	f := nettest.New().
		AddJSON(wiki+"/w/api.php?action=wbsearchentities&format=json&language=en&limit=10&search=Patrick+Collison", `{"search":[{"id":"Q7146257"}]}`).
		AddJSON(wiki+"/w/api.php?action=wbgetentities&format=json&ids=Q7146257&languages=en&props=labels%7Cdescriptions%7Cclaims", `{"entities":{"Q7146257":{"labels":{"en":{"value":"Patrick Collison"}},"descriptions":{"en":{"value":"Co-founder of Stripe"}},"claims":{"P6634":[{"mainsnak":{"datavalue":{"value":"patrickcollison"}}}]}}}}`)
	e := Engine{Kind: "search"}
	in := c.Input{Args: map[string]any{"query": "Patrick Collison", "company": "Stripe"}, NoIndex: true}
	r := e.Run(t.Context(), in, f.Env())
	if !r.OK || r.Count != 1 || r.Items[0].(c.Person).LinkedInURL != origin+"/in/patrickcollison" {
		t.Fatal(r, f.URLs())
	}
	in.Args["company"] = "Microsoft"
	if r = e.Run(t.Context(), in, f.Env()); !r.OK || r.Count != 0 {
		t.Fatal(r)
	}
}

func TestSearchFailureVersusEmpty(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(context.Context, c.HTTPRequest) (*c.HTTPResponse, error) {
		return &c.HTTPResponse{Status: 429}, nil
	}
	f.OnSearch = func(context.Context, c.SearchQuery) ([]c.SearchHit, error) {
		return nil, &c.NetError{Kind: c.ErrChallenge, Status: 202}
	}
	e := Engine{Kind: "search"}
	in := c.Input{Args: map[string]any{"query": "Ada"}}
	for _, sources := range [][]string{nil, {"wikidata"}, {"index.ddg"}} {
		in.Sources = sources
		if r := e.Run(t.Context(), in, f.Env()); r.OK || r.ExitCode() != 6 {
			t.Fatal(r)
		}
	}
	in.Sources = nil
	f.OnSearch = nil
	if r := e.Run(t.Context(), in, f.Env()); !r.OK || !r.Partial || r.Count != 0 {
		t.Fatal(r)
	}
}

func TestHomepageFallback(t *testing.T) {
	f := nettest.New().AddHTML("https://ada.example/", `<script type="application/ld+json">{"@type":"Organization","sameAs":"https://www.linkedin.com/company/ada-inc"}</script>`).
		AddBody(origin+"/company/ada-inc", 429, "", nil)
	r := (Engine{Kind: "company"}).Run(t.Context(), c.Input{Args: map[string]any{"target": "ada.example"}, Sources: []string{company.ID}}, f.Env())
	if r.Count != 1 || !r.Partial {
		t.Fatal(r)
	}
	org := r.Items[0].(c.Company)
	if org.LinkedInURL != origin+"/company/ada-inc" || org.Name != "" || org.Evidence[0].Source != "directed" {
		t.Fatal(org)
	}
}

func TestCompanyDomainAndFallback(t *testing.T) {
	f := nettest.New().AddHTML("https://ada.example/", `<script type="application/ld+json">{"@type":"Organization","sameAs":["https://linkedin.com/company/ada-inc"]}</script>`)
	f.OnFetch = wikiFixture
	u := origin + "/company/ada-inc"
	f.AddHTML(u, `<script type="application/ld+json">{"@type":"Organization","name":"Ada Ltd","url":"https://ada.example","address":{"addressLocality":"London"}}</script>
 <p>1,234 followers</p><dl><div><dt>Industry</dt><dd>Software</dd></div><div><dt>Specialties</dt><dd>Analytics</dd></div></dl>`)
	e := Engine{Kind: "company"}
	in := c.Input{Args: map[string]any{"target": "ada.example"}}
	r := e.Run(t.Context(), in, f.Env())
	if r.Count != 1 {
		t.Fatal(r)
	}
	org := r.Items[0].(c.Company)
	if org.Name != "Ada Ltd" || org.Headquarters != "London" || org.Followers != 1234 || org.Specialties != "Analytics" || org.Domain != "ada.example" {
		t.Fatal(org)
	}
	f.AddBody(u, 999, "", nil)
	r = e.Run(t.Context(), in, f.Env())
	if r.Count != 1 || !r.Partial || r.Items[0].(c.Company).WikidataID != "Q1" {
		t.Fatal(r)
	}
}

const card = `<li><div class="base-card" data-entity-urn="urn:li:jobPosting:42"><a class="base-card__full-link" href="https://www.linkedin.com/jobs/view/role-42?trackingId=a"></a><h3 class="base-search-card__title">Software Engineer</h3><h4 class="base-search-card__subtitle"><a class="hidden-nested-link" href="https://www.linkedin.com/company/ada-inc?trk=abc">Ada</a></h4><span class="job-search-card__location">London</span><time datetime="2026-10-04"></time></div></li>`

func TestJobsAndDetails(t *testing.T) {
	f := nettest.New()
	f.OnFetch = func(_ context.Context, r c.HTTPRequest) (*c.HTTPResponse, error) {
		if !strings.Contains(r.URL, "seeMoreJobPostings") {
			return nil, nil
		}
		u, _ := url.Parse(r.URL)
		q := u.Query()
		for k, v := range map[string]string{"keywords": "engineer", "f_WT": "2", "location": "London", "f_TPR": "r604800", "f_E": "2", "f_JT": "F", "f_C": "123"} {
			if q.Get(k) != v {
				return nil, fmt.Errorf("%s not in %v", k, q)
			}
		}
		switch q.Get("start") {
		case "0":
			return &c.HTTPResponse{Status: 200, Body: []byte(card)}, nil
		case "25":
			return &c.HTTPResponse{Status: 429}, nil
		}
		return nil, fmt.Errorf("bad page")
	}
	for _, kind := range []string{"search", "jobs"} {
		args := map[string]any{"query": "engineer", "keywords": "engineer", "kind": "jobs", "company": "123", "location": "London", "remote": true, "posted": "week", "type": "full", "level": "entry"}
		r := (Engine{Kind: kind}).Run(t.Context(), c.Input{Args: args}, f.Env())
		if r.Count != 1 || !r.Partial || !r.OK || f.Count("search") != 0 {
			t.Fatal(r)
		}
		j := r.Items[0].(c.Job)
		if j.ID != "42" || j.Title != "Software Engineer" || j.Company != "Ada" || j.Location != "London" || j.PostedAt != "2026-10-04" || j.URL != origin+"/jobs/view/role-42" || j.CompanyURL != origin+"/company/ada-inc" {
			t.Fatal(j)
		}
	}
	e := Engine{Kind: "job"}
	in := c.Input{Args: map[string]any{"target": origin + "/jobs/view/role-42?trk=x"}}
	u := guest + "jobPosting/42"
	f.AddHTML(u, `<h2 class="top-card-layout__title">Engineer</h2><div class="show-more-less-html__markup">Build tools.</div><ul class="description__job-criteria-list"><li><h3>Industries</h3><span>Tech</span></li><li><h3>Employment type</h3><span>Full-time</span></li></ul><span class="compensation__salary">$85,000/yr - $100,000/yr</span><a class="apply-button" href="https://ada.example/apply">Apply</a>`)
	r := e.Run(t.Context(), in, f.Env())
	if r.Count != 1 {
		t.Fatal(r)
	}
	j := r.Items[0].(c.Job)
	if j.Description != "Build tools." || j.Employment != "full" || j.Industries != "Tech" || j.SalaryMax != 100000 || j.SalaryUnit != "year" || j.ApplyURL == "" {
		t.Fatal(j)
	}
	f.AddBody(u, 429, "", nil)
	if r = e.Run(t.Context(), in, f.Env()); r.ExitCode() != 6 {
		t.Fatal(r)
	}
}

func TestSearchSurfacesPartialIndexWarnings(t *testing.T) {
	f := nettest.New().AddSearchReport("site:linkedin.com/in Ada Lovelace", c.SearchReport{
		Hits: []c.SearchHit{{Title: "Ada Lovelace - Engineer | LinkedIn", URL: origin + "/in/adalovelace", Engine: "bing"}},
		Sources: []c.SourceStatus{
			{ID: "index.bing", Status: c.SourceOK, Items: 1},
			{ID: "index.ddg", Status: c.SourceBlocked, Reason: "challenge: challenge_required (HTTP 403)"},
		},
		Warnings: []string{"index.ddg: challenge: challenge_required (HTTP 403)"},
	})
	r := (Engine{Kind: "search"}).Run(t.Context(), c.Input{
		Args:    map[string]any{"query": "Ada Lovelace", "kind": "people"},
		Sources: []string{"index.bing", "index.ddg"},
		Limit:   5,
	}, f.Env())
	if !r.OK || !r.Partial || r.Count != 1 {
		t.Fatalf("expected partial ok result, got %+v", r)
	}
	if len(r.Sources) != 2 || r.Sources[1].ID != "index.ddg" || r.Sources[1].Status != c.SourceBlocked {
		t.Fatalf("missing per-engine source statuses: %+v", r.Sources)
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "index.ddg") {
		t.Fatalf("missing ddg warning: %+v", r.Warnings)
	}
}
