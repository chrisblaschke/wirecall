package seo

import (
	"context"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

func finding(id, severity, message, value string) c.SEOFinding {
	section, _, _ := strings.Cut(id, ".")
	return c.SEOFinding{ID: id, Severity: severity, Category: section, Message: message, Value: value}
}

func headers(target string, resp *c.HTTPResponse, grade, tls, chain bool) c.HeaderReport {
	h := c.HeaderReport{URL: target, FinalURL: resp.FinalURL, Status: resp.Status, Headers: map[string]string{}}
	if chain {
		h.Chain = resp.Redirects
	}
	if grade {
		for k, v := range resp.Header {
			switch strings.ToLower(k) {
			case "set-cookie", "set-cookie2", "cookie", "authorization", "proxy-authorization", "authentication-info":
				continue
			}
			h.Headers[k] = strings.Join(v, ", ")
		}
		for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
			if resp.Get(name) != "" {
				continue
			}
			if name == "X-Frame-Options" && strings.Contains(strings.ToLower(resp.Get("Content-Security-Policy")), "frame-ancestors") {
				continue
			}
			h.Missing = append(h.Missing, name)
			h.Findings = append(h.Findings, finding("headers."+strings.ToLower(name), c.FindingWarning, "Consider publishing "+name, ""))
		}
	}
	if tls {
		h.TLS = resp.TLS
		switch {
		case strings.HasPrefix(resp.FinalURL, "http://"):
			h.Findings = append(h.Findings, finding("tls.http", c.FindingWarning, "Use HTTPS for the canonical page", ""))
		case resp.TLS == nil:
			h.Findings = append(h.Findings, finding("tls.unavailable", c.FindingInfo, "No TLS metadata available", ""))
		default:
			if resp.TLS.Version == "TLS 1.0" || resp.TLS.Version == "TLS 1.1" {
				h.Findings = append(h.Findings, finding("tls.version", c.FindingWarning, "Upgrade to modern TLS", resp.TLS.Version))
			}
			if resp.TLS.NotAfter != "" && resp.TLS.DaysLeft < 14 {
				severity := c.FindingWarning
				if resp.TLS.DaysLeft < 0 {
					severity = c.FindingError
				}
				h.Findings = append(h.Findings, finding("tls.expiry", severity, "Renew the page certificate", resp.TLS.NotAfter))
			}
		}
	}
	return h
}

func audit(ctx context.Context, env c.Env, in c.Input, p c.EnginePlan, r *c.EngineResult) {
	pages := make([]*c.HTTPResponse, len(p.Targets))
	errs := make([]error, len(p.Targets))
	var wg sync.WaitGroup
	for i, t := range p.Targets {
		if t.Method != "GET" {
			continue
		}
		wg.Go(func() {
			pages[i], errs[i] = env.Net.Fetch(ctx, c.HTTPRequest{Method: t.Method, Source: t.Source, URL: t.Target})
			if errs[i] == nil {
				errs[i] = webpage.CheckHTML(pages[i])
			}
		})
	}
	wg.Wait()
	if errs[0] != nil {
		r.Fail(errs[0])
		return
	}
	resp := pages[0]
	doc := htmlx.Parse(resp.Body, resp.Get("Content-Type"))
	m := htmlx.ExtractMeta(doc, resp.FinalURL)
	page := c.Page{URL: p.Targets[0].Target, FinalURL: resp.FinalURL, Status: resp.Status, Title: m.Title, Description: m.Description, Canonical: m.Canonical, Lang: m.Lang, Truncated: resp.Truncated, Meta: map[string]string{}}
	report := c.SEOReport{URL: page.URL, FinalURL: resp.FinalURL, Status: resp.Status, Score: 100, Page: &page, Title: m.Title, Counts: map[string]int{}, Findings: []c.SEOFinding{}}
	add := func(id, severity, msg, value string) {
		report.Findings = append(report.Findings, finding(id, severity, msg, value))
	}
	if resp.Truncated {
		r.Warn("The page was truncated; checks cover only the retrieved HTML.", true)
	}
	if resp.Status >= 400 {
		add("content.status", c.FindingError, "Page did not load successfully", strconv.Itoa(resp.Status))
	}
	if selected(in, "meta") {
		for _, tag := range []struct {
			name, value string
			low, high   int
		}{{"title", m.Title, 20, 65}, {"description", m.Description, 50, 165}} {
			n := utf8.RuneCountInString(strings.TrimSpace(tag.value))
			if n == 0 {
				add("meta."+tag.name+".missing", c.FindingError, "Missing "+tag.name, "")
			} else if n < tag.low || n > tag.high {
				add("meta."+tag.name+".length", c.FindingWarning, fmt.Sprintf("Review %s length (suggested %d–%d characters)", tag.name, tag.low, tag.high), strconv.Itoa(n))
			}
		}
		if m.Canonical == "" {
			add("meta.canonical.missing", c.FindingWarning, "Declare a canonical URL", "")
		} else if m.Canonical != resp.FinalURL {
			add("meta.canonical.other", c.FindingInfo, "The canonical URL differs from this page", m.Canonical)
		}
		for k, v := range m.OpenGraph {
			page.Meta["og:"+k] = v
		}
		for k, v := range m.Twitter {
			page.Meta["twitter:"+k] = v
		}
		for _, k := range []string{"og:title", "og:image", "twitter:card"} {
			if page.Meta[k] == "" {
				add("meta."+k+".missing", c.FindingInfo, "Missing "+k+" for sharing previews", "")
			}
		}
	}
	if selected(in, "robots") || selected(in, "meta") {
		page.Meta["robots"] = m.Robots
		page.Meta["x-robots-tag"] = resp.Get("X-Robots-Tag")
		for _, k := range []string{"robots", "x-robots-tag"} {
			if strings.Contains(strings.ToLower(page.Meta[k]), "noindex") {
				add("robots.noindex", c.FindingWarning, "Indexing is disabled by "+k, page.Meta[k])
			}
		}
	}
	if selected(in, "content") {
		prev, h1 := 0, 0
		for _, heading := range doc.Find("h1,h2,h3,h4,h5,h6") {
			level := int(heading.Tag[1] - '0')
			if level == 1 {
				h1++
			}
			if level > prev+1 {
				add("content.heading.skip", c.FindingWarning, "Heading level skipped", heading.Tag)
			}
			prev = level
		}
		if h1 != 1 {
			add("content.h1.count", c.FindingWarning, "Use one main H1 heading", strconv.Itoa(h1))
		}
		page.WordCount = len(strings.Fields(doc.Text()))
	}
	if selected(in, "schema") {
		page.JSONLD = htmlx.ExtractJSONLD(doc)
		if len(page.JSONLD) == 0 {
			if doc.First(`script[type="application/ld+json"]`) != nil {
				add("schema.invalid", c.FindingWarning, "Could not parse JSON-LD", "")
			} else {
				add("schema.missing", c.FindingInfo, "No JSON-LD structured data", "")
			}
		}
	}
	if selected(in, "headers") || selected(in, "tls") {
		h := headers(page.URL, resp, selected(in, "headers"), selected(in, "tls"), true)
		report.Headers = &h
		report.Findings = append(report.Findings, h.Findings...)
	}
	for i, t := range p.Targets {
		if i == 0 || t.Method != "GET" {
			continue
		}
		if errs[i] != nil {
			r.Warn(t.Target+": "+errs[i].Error(), true)
			continue
		}
		aux := pages[i]
		category := "robots"
		if strings.HasSuffix(t.Target, "sitemap.xml") {
			category = "sitemap"
		}
		if aux.Status >= 400 {
			add(category+".status", c.FindingWarning, "Check "+t.Target, strconv.Itoa(aux.Status))
			continue
		}
		if aux.Truncated {
			r.Warn(t.Target+" truncated", true)
			continue
		}
		if category == "sitemap" {
			var root struct{ XMLName xml.Name }
			if xml.Unmarshal(aux.Body, &root) != nil || root.XMLName.Local != "urlset" && root.XMLName.Local != "sitemapindex" {
				add("sitemap.invalid", c.FindingWarning, "Expected a sitemap or sitemap index", t.Target)
			}
		} else if disallowsAll(string(aux.Body)) {
			add("robots.disallow", c.FindingWarning, "robots.txt blocks all paths for wildcard crawlers", t.Target)
		}
	}
	if selected(in, "links") {
		checkLinks(ctx, env, doc, &report, in.Int("check-links", 0), r)
	}
	for _, f := range report.Findings {
		report.Counts[f.Severity]++
		switch f.Severity {
		case c.FindingError:
			report.Score -= 15
		case c.FindingWarning:
			report.Score -= 4
		}
	}
	report.Score = max(0, report.Score)
	r.Add(report)
}

func disallowsAll(body string) bool {
	wildcard := false
	for line := range strings.SplitSeq(body, "\n") {
		line, _, _ = strings.Cut(line, "#")
		key, val, _ := strings.Cut(line, ":")
		val = strings.TrimSpace(val)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "user-agent":
			wildcard = val == "*"
		case "disallow":
			if wildcard && val == "/" {
				return true
			}
		}
	}
	return false
}

func checkLinks(ctx context.Context, env c.Env, doc *htmlx.Node, report *c.SEOReport, n int, r *c.EngineResult) {
	links := htmlx.ExtractLinks(doc, report.FinalURL)
	if len(links) == 0 {
		report.Findings = append(report.Findings, finding("links.empty", c.FindingInfo, "No crawlable links found", ""))
	}
	n = min(n, 20)
	if n <= 0 {
		return
	}
	var wg sync.WaitGroup
	errs := make([]error, n)
	seen := map[string]bool{}
	for _, link := range links {
		if !link.Internal || seen[link.URL] {
			continue
		}
		seen[link.URL] = true
		report.Page.Links = append(report.Page.Links, c.PageLink{URL: link.URL, Text: link.Text, Internal: true, Rel: link.Rel})
		if len(report.Page.Links) == n {
			break
		}
	}
	slots := make(chan struct{}, 6)
	for i, link := range report.Page.Links {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			resp, err := env.Net.Fetch(ctx, c.HTTPRequest{Source: "directed", Method: "HEAD", URL: link.URL})
			if err != nil {
				errs[i] = err
				return
			}
			report.Page.Links[i].Status = resp.Status
		})
	}
	wg.Wait()
	for i, link := range report.Page.Links {
		if errs[i] != nil {
			r.Warn(errs[i].Error(), true)
			continue
		}
		if link.Status == 404 || link.Status == 410 || link.Status >= 500 {
			f := finding("links.broken", c.FindingWarning, "Check linked page", strconv.Itoa(link.Status))
			f.URL = link.URL
			report.Findings = append(report.Findings, f)
		}
	}
}
