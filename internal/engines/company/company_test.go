package company

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func run(t *testing.T, f *nettest.Fake, kind string, args map[string]any) c.EngineResult {
	t.Helper()
	r := (Engine{Kind: kind}).Run(t.Context(), c.Input{Args: args}, f.Env())
	if !r.OK {
		t.Fatalf("%s: %v (calls: %v)", kind, r.Error, f.URLs())
	}
	return r
}
func TestPublicBoards(t *testing.T) {
	for _, tt := range []struct {
		id, path, body string
		salary         float64
	}{
		{"greenhouse", greenhouse + "/v1/boards/acme/jobs", `{"jobs":[{"id":12,"title":"Engineer","absolute_url":"https://example.com/12","location":{"name":"London"},"pay_input_ranges":[{"min_cents":10500000,"max_cents":12000000,"currency_type":"USD"}]},{"title":"Sales","location":{"name":"Berlin"},"absolute_url":"https://example.com/sales"}]}`, 105000},
		{"lever", lever + "/v0/postings/acme?mode=json", `[{"text":"Engineer","categories":{"location":"London","team":"Platform"},"hostedUrl":"https://example.com/1","salaryRange":{"min":100000,"max":110000,"interval":"per-year","currency":"USD"}}]`, 100000},
		{"ashby", ashby + "/posting-api/job-board/acme?includeCompensation=true", `{"jobs":[{"title":"Engineer","location":"London","jobUrl":"https://example.com/2","compensation":{"summaryComponents":[{"compensationType":"Salary","minValue":90000,"maxValue":115000,"interval":"Yearly","currencyCode":"USD"}]}}]}`, 90000},
		{"workable", workable + "/api/v1/widget/accounts/acme", `{"jobs":[{"title":"Engineer","city":"London","shortcode":"xyz"}]}`, 0},
		{"smartrecruiters", smart + "/v1/companies/acme/postings", `{"content":[{"name":"Engineer","location":{"city":"London"},"ref":"https://example.com/3"}]}`, 0},
		{"recruitee", "https://acme.recruitee.com/api/offers/", `{"offers":[{"title":"Engineer","location":"London","careers_url":"https://example.com/4"}]}`, 0},
	} {
		t.Run(tt.id, func(t *testing.T) {
			f := nettest.New().AddJSON(tt.path, tt.body)
			r := run(t, f, "jobs", map[string]any{"company": "acme.com", "ats": tt.id, "query": "engi", "location": "london"})
			if r.Count != 1 || len(f.Requests()) != 1 {
				t.Fatalf("results %+v", r)
			}
			j := r.Items[0].(c.Job)
			if j.Source != tt.id || j.ID == "" || j.Title != "Engineer" || j.Location != "London" || j.SalaryMin != tt.salary || len(j.Evidence) == 0 {
				t.Fatalf("job: %+v", j)
			}
		})
	}
}

func TestJobsBlockedSource(t *testing.T) {
	f := nettest.New().AddBody(boardURL("lever", "acme"), 429, "", nil).
		AddBody(boardURL("ashby", "acme"), 500, "", nil)
	e := Engine{Kind: "jobs"}
	in := c.Input{Args: map[string]any{"company": "acme"}, Sources: []string{"lever", "ashby"}}
	r := e.Run(t.Context(), in, f.Env())
	if r.ExitCode() != c.ExitUpstreamRefused || !r.Partial || len(r.Sources) != 2 ||
		r.Sources[0].Status != c.SourceBlocked || r.Sources[1].Status != c.SourceFailed {
		t.Fatal(r)
	}
	f.AddJSON(boardURL("ashby", "acme"), `{"jobs":[]}`)
	r = e.Run(t.Context(), in, f.Env())
	if !r.OK || !r.Partial || len(r.Sources) != 2 ||
		r.Sources[0].Status != c.SourceBlocked || r.Sources[1].Status != c.SourceEmpty {
		t.Fatal(r)
	}
}

func TestAutoBoardMissIsNotFailure(t *testing.T) {
	f := nettest.New().AddBody(boardURL("lever", "acme"), 404, "", nil).
		AddJSON(boardURL("ashby", "acme"), `{"jobs":[{"title":"Design","jobUrl":"https://example.org/job"}]}`)
	e := Engine{Kind: "jobs"}
	in := c.Input{Args: map[string]any{"company": "acme", "ats": "auto"}, Sources: []string{"lever", "ashby"}}
	r := e.Run(t.Context(), in, f.Env())
	if !r.OK || r.Partial || r.Count != 1 || !slices.ContainsFunc(r.Sources, func(s c.SourceStatus) bool { return s.ID == "lever" && s.Status == c.SourceSkipped }) {
		t.Fatal(r)
	}
	in.Sources = []string{"lever"}
	if r = e.Run(t.Context(), in, f.Env()); !r.OK || r.Partial || r.Count != 0 || r.Sources[0].Status != c.SourceSkipped {
		t.Fatal(r)
	}
	in.Args["ats"] = "lever"
	if r = e.Run(t.Context(), in, f.Env()); r.OK || r.ExitCode() != c.ExitNotFound || r.Sources[0].Status != c.SourceFailed {
		t.Fatal(r)
	}
}

func TestAshbyCompensation(t *testing.T) {
	f := nettest.New().AddJSON(boardURL("ashby", "Acme"), `{"jobs":[
		{"title":"Design","jobUrl":"https://example.org/a","compensation":{"compensationTierSummary":"$81K – $87K • 0.5% – 1.75%","summaryComponents":[
			{"compensationType":"Bonus","minValue":1000,"maxValue":2000},
			{"compensationType":"EquityPercentage","minValue":0.5,"maxValue":1.75},
			{"compensationType":"Salary","interval":"1 YEAR","currencyCode":"USD","minValue":81000,"maxValue":87000}]}},
		{"title":"Sales","companyName":"Acme Inc","jobUrl":"https://example.org/b","compensation":{"compensationTierSummary":"£30 – £45/hr • Offers Bonus"}},
		{"title":"Developer","jobUrl":"https://example.org/c","compensation":{"compensationTierSummary":"€85.5K - €96K per year"}},
		{"title":"Lead","jobUrl":"https://example.org/d","compensation":{"summaryComponents":[{"min":7500,"max":9000,"currency":"CAD","interval":"1 MONTH"}]}}
	]}`)
	r := run(t, f, "jobs", map[string]any{"company": "Acme", "ats": "ashby"})
	if r.Count != 4 {
		t.Fatal(r)
	}
	for i, tt := range []struct {
		company, currency, unit string
		lo, hi                  float64
	}{
		{"Acme", "USD", "year", 81000, 87000}, {"Acme Inc", "GBP", "hour", 30, 45}, {"Acme", "EUR", "year", 85500, 96000}, {"Acme", "CAD", "month", 7500, 9000},
	} {
		j := r.Items[i].(c.Job)
		if j.Company != tt.company || j.Currency != tt.currency || j.SalaryUnit != tt.unit || j.SalaryMin != tt.lo || j.SalaryMax != tt.hi {
			t.Fatal(j)
		}
	}
}

func TestCareerTimeoutWarnsOnSuccessfulFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := nettest.New().AddJSON(boardURL("ashby", "example"), `{"jobs":[{"title":"Design","jobUrl":"https://example.org/job"}]}`)
		f.OnFetch = func(ctx context.Context, req c.HTTPRequest) (*c.HTTPResponse, error) {
			if req.URL == "https://example.com/careers" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return nil, nil
		}
		in := c.Input{Args: map[string]any{"company": "example.com"}, Sources: []string{"ashby"}}
		r := (Engine{Kind: "jobs"}).Run(t.Context(), in, f.Env())
		if !r.OK || r.Count != 1 || !r.Partial || !strings.Contains(strings.Join(r.Warnings, " "), "careers page detection timed out") {
			t.Fatalf("expected fallback job with a timeout warning, got %+v", r)
		}
	})
}

func TestCareerDetection(t *testing.T) {
	f := nettest.New().AddHTML("https://example.com/careers", `<a href="https://jobs.ashbyhq.com/Acme">Roles</a><a href="https://jobs.lever.co.evil.org/no">no</a>`).
		AddJSON(ashby+"/posting-api/job-board/Acme?includeCompensation=true", `{"jobs":[{"title":"Design","jobUrl":"https://example.com/job"}]}`)
	r := run(t, f, "jobs", map[string]any{"company": "example.com"})
	if r.Count != 1 || len(f.Requests()) != 2 {
		t.Fatalf("%+v: %v", r, f.URLs())
	}
}
func TestPublicProducts(t *testing.T) {
	f := nettest.New().AddHTML("https://example.com/", `<meta name="generator" content="Ghost 5"><script src="https://js.stripe.com/v3/"></script><script src="https://widget.intercom.io.example.com/x"></script><a href="/about">About</a>`).
		AddHTML("https://example.com/about", `<script src="//us.i.posthog.com/array.js"></script>`).
		AddDNS("MX", "example.com", c.DNSAnswer{MX: []c.MXRecord{{Host: "aspmx.l.google.com."}}})
	r := run(t, f, "tech", map[string]any{"url": "example.com", "pages": 2})
	var names []string
	for _, item := range r.Items {
		sig := item.(c.TechSignal)
		if len(sig.Evidence) == 0 || sig.Confidence <= 0 || sig.Confidence > 1 {
			t.Fatalf("bad signal %+v", sig)
		}
		names = append(names, sig.Name)
	}
	slices.Sort(names)
	if strings.Join(names, ",") != "Ghost,Google Workspace,PostHog,Stripe" {
		t.Fatal(names)
	}
}
func TestPardotAndWorkspaceLabels(t *testing.T) {
	f := nettest.New().AddHTML("https://example.org/", `<script src="https://pi.pardot.com/pd.js"></script>`).
		AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "smtp.google.com."}}})
	r := run(t, f, "tech", map[string]any{"url": "example.org", "pages": 1})
	var names []string
	for _, item := range r.Items {
		names = append(names, item.(c.TechSignal).Name)
	}
	if !slices.Contains(names, "Google Workspace") || !slices.Contains(names, "Salesforce Account Engagement (Pardot)") {
		t.Fatal(names)
	}
}

func TestTechAssetPathsAreSiteBound(t *testing.T) {
	const target = "https://shop.example.com/"
	for _, tc := range []struct {
		name, html, want string
	}{
		{"third party", `<script src="https://partner.test/wp-content/plugin.js"></script>
			<link rel="stylesheet" href="//cdn.example.com/_next/static/style.css">
			<iframe src="https://partner.s3.amazonaws.com/widget"></iframe>`, ""},
		{"external base", `<base href="https://partner.test/"><script src="/wp-includes/app.js"></script>`, ""},
		{"same site", `<script src="/wp-includes/app.js"></script>
			<link rel="stylesheet" href="//cdn.shop.example.com/_next/static/style.css">`, "Next.js,WordPress"},
		{"turbo", `<form data-turbo="true"></form>`, "Hotwire Turbo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := nettest.New().AddHTML(target, tc.html)
			r := run(t, f, "tech", map[string]any{"url": target, "pages": 1})
			var names []string
			for _, item := range r.Items {
				sig := item.(c.TechSignal)
				if sig.Name == "Hotwire Turbo" && sig.Category != "framework" {
					t.Errorf("unexpected Turbo category %q", sig.Category)
				}
				names = append(names, sig.Name)
			}
			slices.Sort(names)
			if got := strings.Join(names, ","); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTechHeadersPathsDOMAndPreconnect(t *testing.T) {
	htmlBody := `<!doctype html><html><head>
		<link rel="preconnect" href="https://b.stripecdn.com">
		<link rel="modulepreload" href="https://cdn.jsdelivr.net/npm/pkg/index.js">
		<link rel="stylesheet" href="/_next/static/css/app.css">
		<script src="/_astro/client.js"></script>
	</head><body>
		<div id="__next" data-reactroot="" hx-get="/items" x-data="{open:false}" ng-version="18.0.0">
			<p>We write about Fastly, Netlify, Akamai, SvelteKit, and Vue.js in plain text.</p>
		</div>
	</body></html>`
	f := nettest.New().AddResponse("GET", "https://example.com/", &c.HTTPResponse{
		Status: 200,
		Header: map[string][]string{
			"Content-Type": {"text/html; charset=utf-8"},
			"Server":       {"cloudflare"},
			"CF-Ray":       {"8a1b2c3d-DFW"},
			"X-Vercel-Id":  {"iad1::abc"},
			"X-Powered-By": {"Next.js"},
		},
		Body: []byte(htmlBody),
	})
	r := run(t, f, "tech", map[string]any{"url": "example.com", "pages": 1})
	var names []string
	for _, item := range r.Items {
		sig := item.(c.TechSignal)
		if len(sig.Evidence) == 0 {
			t.Fatalf("signal without evidence: %+v", sig)
		}
		names = append(names, sig.Name)
	}
	for _, want := range []string{"Cloudflare", "Vercel", "Next.js", "Astro", "React", "HTMX", "Alpine.js", "Angular", "Stripe", "jsDelivr"} {
		if !slices.Contains(names, want) {
			t.Errorf("missing expected tech %q in %v", want, names)
		}
	}
	for _, forbidden := range []string{"Fastly", "Netlify", "Akamai", "SvelteKit", "Vue.js"} {
		if slices.Contains(names, forbidden) {
			t.Errorf("false positive from body text: %q in %v", forbidden, names)
		}
	}
}

func TestEnrichGraphAndRepositoryFallback(t *testing.T) {
	f := nettest.New().AddHTML("https://example.com/", `<script type="application/ld+json">{"@graph":[
		{"@type":"Organization","name":"Publisher","description":"Wrong","sameAs":"https://github.com/publisher"},
		{"@type":["Thing","Corporation"],"name":"Lab","url":"https://www.example.com","logo":{"@id":"#img"},"address":{"@id":"#hq"},"sameAs":["https://github.com/lab/repo","https://www.linkedin.com/company/lab"]},
		{"@id":"#hq","addressLocality":"Paris"},{"@id":"#img","url":"/logo"}
	]}</script>`).AddHTML("https://example.com/about", `<a href="https://github.com/lab">Code</a>`).AddJSON(github+"/orgs/lab", `{"followers":37}`)
	r := (Engine{Kind: "enrich"}).Run(t.Context(), c.Input{Args: map[string]any{"company": "example.com", "include": []string{"overview", "social"}}, Sources: []string{"github"}}, f.Env())
	if !r.OK || r.Partial || r.Count != 1 || len(f.Requests()) != 3 {
		t.Fatal(r, f.URLs())
	}
	got := r.Items[0].(c.Company)
	if got.Name != "Lab" || got.Description != "" || got.Headquarters != "Paris" || got.LogoURL != "https://example.com/logo" || got.LinkedInURL != "https://www.linkedin.com/company/lab" || got.Followers != 37 {
		t.Fatal(got)
	}
}

func TestEnrichChallenge(t *testing.T) {
	const home = "https://example.com/"
	const blocked = "<title>Just a moment...</title><h1>Not a company</h1>"
	f := nettest.New().AddHTML(home, blocked).AddHTML(home+"about", blocked)
	in := c.Input{Args: map[string]any{"company": "example.com", "include": []string{"overview"}}, Sources: []string{"directed"}}
	e := Engine{Kind: "enrich"}
	if r := e.Run(t.Context(), in, f.Env()); r.ExitCode() != c.ExitUpstreamRefused || r.Count != 0 {
		t.Fatal(r)
	}
	f.AddHTML(home+"about", `<meta property="og:site_name" content="Example"><title>Example</title>`)
	if r := e.Run(t.Context(), in, f.Env()); !r.OK || !r.Partial || r.Items[0].(c.Company).Name != "Example" {
		t.Fatal(r)
	}
}

func TestEnrichSelective(t *testing.T) {
	f := nettest.New().AddHTML("https://example.com/", `<script type="application/ld+json">{"@type":"Organization","name":"Example","logo":"/logo.png","sameAs":["https://www.linkedin.com/company/example","https://github.com/example"]}</script>`).
		AddHTML("https://example.com/about", `<script type="application/ld+json">{"@type":"Person","name":"Alex Example","jobTitle":"Designer"}</script>`).
		AddJSON(github+"/orgs/example", `{"followers":17}`).
		AddDNS("TXT", "_dmarc.example.com", c.DNSAnswer{Records: []string{"v=DMARC1; p=reject"}})
	in := c.Input{Args: map[string]any{"company": "example.com", "include": []string{"overview", "social", "people", "dns"}}, Sources: []string{"github"}}
	r := (Engine{Kind: "enrich"}).Run(t.Context(), in, f.Env())
	if !r.OK || r.Count != 2 || len(f.Requests()) != 3 {
		t.Fatalf("%+v %v", r, f.URLs())
	}
	co := r.Items[0].(c.Company)
	if co.Name != "Example" || co.LogoURL != "https://example.com/logo.png" || co.LinkedInURL == "" || co.Followers != 17 || r.Items[1].(c.Person).Title != "Designer" {
		t.Fatalf("%+v", r)
	}
	if !slices.ContainsFunc(co.Evidence, func(e c.Evidence) bool { return e.Field == "dns.dmarc_policy" && e.Value == "reject" }) {
		t.Fatal(co.Evidence)
	}
}
func TestWikidataAndHistory(t *testing.T) {
	f := nettest.New().
		AddHTML("https://example.com/", "<html></html>").
		AddHTML("https://example.com/about", "<html></html>").
		AddJSON(wiki+"/w/api.php?action=wbsearchentities&format=json&language=en&limit=5&search=example", `{"search":[{"id":"Q1","label":"Wrong"},{"id":"Q2","label":"Example","description":"A corporation"}]}`).
		AddJSON(wiki+"/w/api.php?action=wbgetentities&format=json&ids=Q1%7CQ2&props=claims", `{"entities":{
 "Q1":{"claims":{"P856":[{"mainsnak":{"datavalue":{"value":"https://wrong.example/"}}}]}},
 "Q2":{"claims":{
 "P856":[{"mainsnak":{"datavalue":{"value":"https://www.example.com/"}}}],
 "P4264":[{"mainsnak":{"datavalue":{"value":"example"}}}],
 "P571":[{"mainsnak":{"datavalue":{"value":{"time":"+1980-01-01T00:00:00Z"}}}}],
 "P159":[{"mainsnak":{"datavalue":{"value":{"id":"Q3"}}}}]
 }}}}`).
		AddJSON(wiki+"/w/api.php?action=wbgetentities&format=json&ids=Q3&languages=en&props=labels", `{"entities":{"Q3":{"labels":{"en":{"value":"Austin"}}}}}`).
		AddJSON(archive+"/cdx/search/cdx?fl=timestamp&output=json&url=example.com", `[["timestamp"],["20180201120000"],["20140101120000"]]`)
	r := run(t, f, "enrich", map[string]any{"company": "example.com", "include": []string{"overview", "social", "history"}})
	co := r.Items[0].(c.Company)
	if r.Partial || co.WikidataID != "Q2" || co.Founded != "1980" || co.Headquarters != "Austin" || co.LinkedInURL != linkedin+"/company/example" || co.FirstSeen != "20140101120000" {
		t.Fatalf("%+v (requests %v)", r, f.URLs())
	}
}

func TestFilings(t *testing.T) {
	f := nettest.New().AddJSON(sec+"/files/company_tickers.json", `{"0":{"ticker":"ACME","cik_str":123,"title":"ACME Corp"}}`).
		AddJSON(secData+"/submissions/CIK0000000123.json", `{"name":"Acme","tickers":["ACME"],"filings":{"recent":{"form":["8-K","10-K"],"accessionNumber":["1","23-45"],"primaryDocument":["a.htm","b.htm"],"filingDate":["2025-01-01"]}}}`).
		AddJSON(secData+"/api/xbrl/companyfacts/CIK0000000123.json", `{"facts":{"us-gaap":{"Assets":{}}}}`)
	r := run(t, f, "filings", map[string]any{"query": "acme", "forms": []string{"10-K"}, "facts": true})
	if r.Count != 1 {
		t.Fatal(r)
	}
	row := r.Items[0].(c.FilingRecord)
	if !strings.HasSuffix(row.URL, "/123/2345/b.htm") || row.Facts["us-gaap"] == nil || row.Form != "10-K" || row.FiledAt != "" {
		t.Fatal(row)
	}
	f.Reset()
	r = run(t, f, "filings", map[string]any{"query": "123"})
	if r.Count != 2 || len(f.Requests()) != 1 {
		t.Fatal(r)
	}
}
func TestGLEIF(t *testing.T) {
	const id = "HWUPKR0MPOU8FGXBT394"
	const record = `{"id":"HWUPKR0MPOU8FGXBT394","attributes":{"entity":{"legalName":{"name":"Example"}}}}`
	f := nettest.New().AddJSON(gleif+"/api/v1/lei-records/"+id, `{"data":`+record+"}").
		AddJSON(gleif+"/api/v1/lei-records?filter%5Bentity.legalName%5D=Example", `{"data":[`+record+"]}")
	for _, q := range []string{id, "Example"} {
		r := run(t, f, "filings", map[string]any{"query": q, "registry": "gleif"})
		if r.Count != 1 || r.Items[0].(c.FilingRecord).LEI != id || r.Items[0].(c.FilingRecord).Company != "Example" {
			t.Fatal(r)
		}
	}
}

func TestGetChallengeOnErrorStatus(t *testing.T) {
	cf := []byte(`<html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure /cdn-cgi/challenge-platform</body></html>`)
	for _, status := range []int{403, 503} {
		f := nettest.New().AddBody("https://example.org/", status, "text/html", cf)
		_, err := get(t.Context(), f.Env(), "directed", "https://example.org/")
		var ne *c.NetError
		if !errors.As(err, &ne) || ne.Kind != c.ErrChallenge || ne.Status != status {
			t.Fatalf("status %d: expected ErrChallenge, got %v", status, err)
		}
	}
}
