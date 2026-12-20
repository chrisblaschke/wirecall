package seo

import (
	"slices"
	"strings"
	"testing"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func TestAudit(t *testing.T) {
	const home = "https://example.com/"
	f := nettest.New().AddResponse("GET", home, &c.HTTPResponse{
		Body:   []byte(`<title>Title</title><link rel="canonical" href="/"><meta name="robots" content="noindex"><script type="application/ld+json">{"@type":"WebPage"}</script><h1>Hi</h1><h3>News</h3><a href="/gone">gone</a><a href="https://elsewhere.org/">elsewhere</a>`),
		Header: map[string][]string{"X-Frame-Options": {"DENY"}, "Set-Cookie": {"private"}}, TLS: &c.TLSInfo{Version: "TLS 1.3", NotAfter: "2026-12-19T00:00:00Z", DaysLeft: 2},
	}).AddHTML(home+"robots.txt", "User-agent: *\nDisallow: /\n").AddHTML(home+"sitemap.xml", "<urlset/>").AddBody(home+"gone", 404, "text/plain", nil)
	r := (Engine{"audit"}).Run(t.Context(), c.Input{Args: map[string]any{"url": home, "check-links": 5}}, f.Env())
	if !r.OK || r.Partial || r.Count != 1 || len(f.Requests()) != 4 {
		t.Fatalf("%+v %v", r, f.URLs())
	}
	report := r.Items[0].(c.SEOReport)
	if report.Score >= 100 || report.Counts["warning"] < 4 || report.Page.Canonical != home || len(report.Page.JSONLD) != 1 || report.Headers.Headers["Set-Cookie"] != "" {
		t.Fatal(report)
	}
	for _, id := range []string{"robots.noindex", "robots.disallow", "meta.description.missing", "content.heading.skip", "links.broken", "tls.expiry"} {
		if !slices.ContainsFunc(report.Findings, func(f c.SEOFinding) bool { return f.ID == id }) {
			t.Fatalf("missing %s: %+v", id, report.Findings)
		}
	}
	f.Reset()
	r = (Engine{"audit"}).Run(t.Context(), c.Input{Args: map[string]any{"url": home, "only": []string{"schema"}}}, f.Env())
	if len(f.Requests()) != 1 || r.Items[0].(c.SEOReport).Score != 100 {
		t.Fatal(r)
	}
}
func TestAuditRefusals(t *testing.T) {
	const home = "https://example.com/"
	const blocked = "<title>Just a moment...</title>"
	f := nettest.New().AddHTML(home+"robots.txt", blocked).AddHTML(home+"sitemap.xml", "<urlset/>")
	in := c.Input{Args: map[string]any{"url": home}}
	e := Engine{"audit"}
	for _, status := range []int{200, 403} {
		f.AddBody(home, status, "text/html", []byte(blocked))
		if r := e.Run(t.Context(), in, f.Env()); r.ExitCode() != c.ExitUpstreamRefused || r.Count != 0 {
			t.Fatal(r)
		}
	}
	f.AddBody(home, 403, "text/html", []byte("<title>Forbidden</title>"))
	r := e.Run(t.Context(), in, f.Env())
	if !r.OK || !r.Partial || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "robots.txt") ||
		!slices.ContainsFunc(r.Items[0].(c.SEOReport).Findings, func(f c.SEOFinding) bool { return f.ID == "content.status" }) {
		t.Fatal(r)
	}
}

func TestResolvePartialFamilies(t *testing.T) {
	f := nettest.New().AddDNS("A", "a.example", c.DNSAnswer{Records: []string{"192.0.2.1"}}).AddDNSError("AAAA", "a.example", c.PolicyError("unavailable")).AddDNSError("A", "b.example", c.PolicyError("unavailable"))
	rows := []c.SubdomainRecord{{Name: "a.example"}, {Name: "b.example"}, {Name: "c.example"}}
	r := c.NewResult("seo subdomains")
	resolveSubdomains(t.Context(), f, rows, &r)
	if !r.Partial || len(r.Warnings) != 2 || !strings.Contains(r.Warnings[0], "a.example AAAA") || !strings.Contains(r.Warnings[1], "b.example A") || rows[0].Resolves == nil || !*rows[0].Resolves || rows[1].Resolves != nil || rows[2].Resolves == nil || *rows[2].Resolves {
		t.Fatal(r, rows)
	}
}

func TestDNS(t *testing.T) {
	const d = "example.org"
	f := nettest.New().AddDNS("MX", d, c.DNSAnswer{MX: []c.MXRecord{{Host: "smtp.google.com."}}}).
		AddDNS("TXT", d, c.DNSAnswer{Records: []string{"V=SpF1\t-all", "v=spf10 +all"}}).
		AddDNS("TXT", "_dmarc."+d, c.DNSAnswer{Records: []string{"v=DMARC1; p=reject", "v=DMARC10; p=none"}}).
		AddDNS("TXT", "mail._domainkey."+d, c.DNSAnswer{Records: []string{"v=DKIM1; p=abc"}}).
		AddDNS("SOA", d, c.DNSAnswer{Records: []string{"example.org SOA"}}).
		AddDNS("CAA", d, c.DNSAnswer{Records: []string{`0 issue "ca.example"`}}).
		AddDNS("DS", d, c.DNSAnswer{Records: []string{"1 2 3 4"}})
	in := c.Input{Args: map[string]any{"domain": d, "dkim-selectors": []string{"mail"}}}
	r := (Engine{"dns"}).Run(t.Context(), in, f.Env())
	if !r.OK || r.Count != 1 {
		t.Fatal(r)
	}
	report := r.Items[0].(c.DNSReport)
	if report.MailProvider != "Google Workspace" || report.DKIM["mail"] == "" || report.DMARC != "v=DMARC1; p=reject" || report.SPF != "V=SpF1\t-all" || !strings.Contains(strings.Join(report.NotChecked, ","), "not checked (use --doh)") {
		t.Fatal(report)
	}
	f.Reset()
	in.Args["doh"] = "cloudflare"
	r = (Engine{"dns"}).Run(t.Context(), in, f.Env())
	report = r.Items[0].(c.DNSReport)
	if report.SOA == "" || len(report.CAA) != 1 || len(report.Findings) != 1 || report.Findings[0].ID != "dns.dnssec" || len(report.NotChecked) > 0 {
		t.Fatal(report)
	}
	n := 0
	for _, call := range f.Calls() {
		if call.DNS.DoH == "cloudflare" {
			n++
		}
	}
	if n != 3 {
		t.Fatal(n)
	}
}
func TestHeaders(t *testing.T) {
	f := nettest.New().AddResponse("GET", "https://example.org/", &c.HTTPResponse{TLS: &c.TLSInfo{Version: "TLS 1.3"}, Redirects: []string{"https://example.org/"}, FinalURL: "https://www.example.org/"})
	r := (Engine{"headers"}).Run(t.Context(), c.Input{Args: map[string]any{"url": "https://example.org/", "tls": true, "chain": true}}, f.Env())
	if r.Count != 1 {
		t.Fatal(r)
	}
	h := r.Items[0].(c.HeaderReport)
	if h.TLS == nil || len(h.Chain) != 1 || len(h.Missing) != 5 {
		t.Fatal(h)
	}
}

func TestSubdomainsRejectsPublicSuffixBeforeFetch(t *testing.T) {
	for _, domain := range []string{"co.uk", "*.GitHub.IO.", "blogspot.com", "www.co.uk"} {
		f := nettest.New()
		in := c.Input{Args: map[string]any{"domain": domain}}
		r := (Engine{"subdomains"}).Run(t.Context(), in, f.Env())
		if r.ExitCode() != c.ExitUsage || !strings.Contains(r.Error.Message, "public or shared suffix") || len(f.Requests()) != 0 {
			t.Errorf("%s: expected usage error before fetch, got %+v, calls %v", domain, r.Error, f.URLs())
		}
	}
}

func TestSubdomains(t *testing.T) {
	const d = "example.org"
	f := nettest.New().
		AddJSON(crtshOrigin+"/?output=json&q=%25.example.org", `[
			{"common_name":"*.api.example.org","name_value":"*.api.example.org\napi.example.org\nother.evil.org","not_before":"2024-03-01T00:00:00"},
			{"common_name":"docs.example.org","name_value":"docs.example.org","not_before":"2025-05-10T00:00:00"}
		]`).
		AddJSON(certspotterOrigin+"/v1/issuances?domain=example.org&expand=dns_names&include_subdomains=true", `[
			{"dns_names":["api.example.org","app.example.org","example.org.evil.net"],"not_before":"2026-01-15T12:00:00Z"}
		]`).
		AddJSON(waybackOrigin+"/cdx/search/cdx?collapse=urlkey&fl=original%2Ctimestamp&limit=500&output=json&url=%2A.example.org%2F%2A", `[
			["original","timestamp"],
			["https://api.example.org/v1","20230102120000"],
			["http://blog.example.org/post","20240615000000"]
		]`).
		AddDNS("A", "api.example.org", c.DNSAnswer{Records: []string{"93.184.216.34"}}).
		AddDNS("AAAA", "api.example.org", c.DNSAnswer{Records: []string{"2606:2800:220:1:248:1893:25c8:1946"}})

	e := Engine{"subdomains"}
	if err := e.Spec().Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := e.Plan(c.Input{Args: map[string]any{"domain": d, "resolve": true}})
	if err != nil || len(plan.Targets) != 4 {
		t.Fatalf("unexpected plan: %+v err=%v", plan, err)
	}

	r := e.Run(t.Context(), c.Input{Args: map[string]any{"domain": d, "resolve": true}}, f.Env())
	if !r.OK || r.Partial || r.Count != 4 || len(r.Sources) != 3 {
		t.Fatalf("unexpected result: %+v %v", r, f.URLs())
	}
	api := r.Items[0].(c.SubdomainRecord)
	if api.Name != "api.example.org" || !slices.Equal(api.Sources, []string{"certspotter", "crtsh", "wayback"}) ||
		api.FirstSeen != "2023-01-02" || api.LastSeen != "2026-01-15" ||
		api.Resolves == nil || !*api.Resolves || len(api.IPs) != 2 {
		t.Fatalf("unexpected api record: %+v", api)
	}
	appRec := r.Items[1].(c.SubdomainRecord)
	if appRec.Name != "app.example.org" || appRec.Resolves == nil || *appRec.Resolves {
		t.Fatalf("expected unresolved app record, got %+v", appRec)
	}

	// Partial failure: crtsh 429, certspotter + wayback succeed.
	f.AddBody(crtshOrigin+"/?output=json&q=%25.example.org", 429, "text/plain", nil)
	r = e.Run(t.Context(), c.Input{Args: map[string]any{"domain": d}}, f.Env())
	if !r.OK || !r.Partial || r.Count != 3 || len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "crtsh") {
		t.Fatalf("expected partial result on crtsh 429, got %+v", r)
	}
}
