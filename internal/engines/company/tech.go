package company

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

// Original MIT-licensed rules for public products. Match asset domains on a
// label boundary, never on page text. No version or vulnerability inference.
//
//go:embed fingerprints.json
var ruleData []byte

type rule struct{ Name, Category, Kind, Value string }

var rules []rule

func init() {
	if err := json.Unmarshal(ruleData, &rules); err != nil {
		panic(err)
	}
}

type signals []c.TechSignal

func (s *signals) add(r rule, ev c.Evidence) {
	for i, t := range *s {
		if t.Name != r.Name {
			continue
		}
		if !slices.Contains(t.Evidence, ev) {
			(*s)[i].Evidence = append(t.Evidence, ev)
		}
		return
	}
	*s = append(*s, c.TechSignal{Name: r.Name, Category: r.Category, Confidence: .9, Evidence: []c.Evidence{ev}})
}
func suffix(host, domain string) bool { return host == domain || strings.HasSuffix(host, "."+domain) }
func (s *signals) page(doc *htmlx.Node, target string) {
	for _, n := range doc.Find("script[src],link[href],iframe[src],meta[name]") {
		var host, generator string
		if n.Tag == "meta" {
			name, _ := n.Attr("name")
			if !strings.EqualFold(name, "generator") {
				continue
			}
			generator, _ = n.Attr("content")
		} else {
			raw, _ := n.Attr("src")
			if n.Tag == "link" {
				rel, _ := n.Attr("rel")
				if !strings.EqualFold(rel, "stylesheet") {
					continue
				}
				raw, _ = n.Attr("href")
			}
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			host = strings.ToLower(u.Hostname())
		}
		for _, r := range rules {
			if r.Kind == "asset" && suffix(host, r.Value) || r.Kind == "generator" && strings.HasPrefix(strings.ToLower(generator), strings.ToLower(r.Value)) {
				s.add(r, evidence("name", r.Value, "directed", target, c.MethodHTML))
			}
		}
	}
}
func mailQueries(domain string) []c.DNSQuery {
	domain = strings.TrimPrefix(domain, "www.")
	return []c.DNSQuery{{Type: "MX", Name: domain}, {Type: "TXT", Name: domain}, {Type: "TXT", Name: "_dmarc." + domain}}
}

type mailInfo struct {
	provider string
	signals  signals
	evidence []c.Evidence
	errors   []error
}

func mail(ctx context.Context, env c.Env, domain string) mailInfo {
	var info mailInfo
	queries := mailQueries(domain)
	ans := make([]c.DNSAnswer, len(queries))
	errs := make([]error, len(queries))
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Go(func() { ans[i], errs[i] = env.Net.Resolve(ctx, q) })
	}
	wg.Wait()
	for i, a := range ans {
		if errs[i] != nil {
			info.errors = append(info.errors, errs[i])
			continue
		}
		for _, mx := range a.MX {
			host := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
			for _, rule := range rules {
				if rule.Kind != "mx" || !suffix(host, rule.Value) {
					continue
				}
				if info.provider == "" {
					info.provider = rule.Name
				}
				ev := evidence("mail_provider", rule.Name, "directed", queries[i].Name, c.MethodDNS)
				info.signals.add(rule, ev)
				info.evidence = append(info.evidence, ev)
			}
		}
		for _, txt := range a.Records {
			txt = strings.ToLower(txt)
			if strings.HasPrefix(txt, "v=spf1 ") {
				for part := range strings.FieldsSeq(txt) {
					if strings.HasPrefix(part, "include:") {
						info.evidence = append(info.evidence, evidence("dns.spf_include", strings.TrimPrefix(part, "include:"), "directed", queries[i].Name, c.MethodDNS))
					}
				}
			}
			if strings.HasPrefix(txt, "v=dmarc1;") {
				for part := range strings.SplitSeq(txt, ";") {
					if policy, ok := strings.CutPrefix(strings.TrimSpace(part), "p="); ok {
						info.evidence = append(info.evidence, evidence("dns.dmarc_policy", policy, "directed", queries[i].Name, c.MethodDNS))
					}
				}
			}
		}
	}
	return info
}

func tech(ctx context.Context, env c.Env, in c.Input, r *c.EngineResult) {
	u := companyURL(in.String("url"))
	var info mailInfo
	var wg sync.WaitGroup
	wg.Go(func() { info = mail(ctx, env, u.Hostname()) })
	var found signals
	home, err := get(ctx, env, "directed", u.String())
	if err == nil {
		doc := htmlx.Parse(home.Body, home.Get("Content-Type"))
		found.page(doc, home.FinalURL)
		pages := min(max(in.Int("pages", 5), 1), 5)
		seen := map[string]bool{home.FinalURL: true, u.String(): true}
		var links []string
		for _, link := range htmlx.ExtractLinks(doc, home.FinalURL) {
			if len(links) >= pages-1 {
				break
			}
			v := companyURL(link.URL)
			if v == nil || !link.Internal || v.RawQuery != "" || seen[v.String()] {
				continue
			}
			seen[v.String()] = true
			links = append(links, v.String())
		}
		responses := make([]*c.HTTPResponse, len(links))
		errs := make([]error, len(links))
		for i, l := range links {
			wg.Go(func() { responses[i], errs[i] = get(ctx, env, "directed", l) })
		}
		wg.Wait()
		for i, p := range responses {
			if errs[i] != nil {
				r.Warn(errs[i].Error(), true)
				continue
			}
			found.page(htmlx.Parse(p.Body, p.Get("Content-Type")), p.FinalURL)
		}
	} else {
		wg.Wait()
		r.Warn(err.Error(), true)
	}
	for _, e := range info.errors {
		r.Warn(e.Error(), true)
	}
	if err != nil && len(info.signals) == 0 {
		r.Fail(err)
	}
	for _, v := range append(found, info.signals...) {
		r.Add(v)
	}
}
