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
	"github.com/chrisblaschke/wirecall/internal/textx"
)

// Original MIT-licensed rules for public products. Match asset domains on a
// label boundary, HTTP response headers, asset paths, and DOM attributes —
// never on page text. No version or vulnerability inference.
//
//go:embed fingerprints.json
var ruleData []byte

type rule struct{ Name, Category, Kind, Value string }

type headerRule struct {
	rule
	pattern string // "*" means header presence
}

type attrPrefixRule struct {
	rule
	prefix string
}

var (
	assetRules     map[string][]rule
	pathRules      []rule
	generatorRules []rule
	mxRules        []rule
	headerRules    map[string][]headerRule // lower header name -> rules
	domIDRules     map[string][]rule       // lower id value -> rules
	domAttrRules   map[string][]rule       // lower attr name -> rules
	domAttrPrefix  []attrPrefixRule
)

var loadRules = sync.OnceFunc(func() {
	var rules []rule
	if err := json.Unmarshal(ruleData, &rules); err != nil {
		panic(err)
	}
	assetRules = map[string][]rule{}
	headerRules = map[string][]headerRule{}
	domIDRules = map[string][]rule{}
	domAttrRules = map[string][]rule{}
	for _, r := range rules {
		switch r.Kind {
		case "asset":
			assetRules[r.Value] = append(assetRules[r.Value], r)
		case "path":
			r.Value = strings.ToLower(r.Value)
			pathRules = append(pathRules, r)
		case "generator":
			generatorRules = append(generatorRules, r)
		case "mx":
			mxRules = append(mxRules, r)
		case "header":
			hdr, pat, ok := strings.Cut(strings.ToLower(r.Value), ":")
			if ok && hdr != "" {
				headerRules[hdr] = append(headerRules[hdr], headerRule{rule: r, pattern: pat})
			}
		case "dom":
			lower := strings.ToLower(r.Value)
			if id, ok := strings.CutPrefix(lower, "id="); ok && id != "" {
				domIDRules[id] = append(domIDRules[id], r)
			} else if attr, ok := strings.CutPrefix(lower, "attr="); ok && attr != "" {
				if pfx, wild := strings.CutSuffix(attr, "*"); wild {
					domAttrPrefix = append(domAttrPrefix, attrPrefixRule{rule: r, prefix: pfx})
				} else {
					domAttrRules[attr] = append(domAttrRules[attr], r)
				}
			}
		}
	}
})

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

func linkAssetRel(rel string) bool {
	for tok := range strings.FieldsSeq(strings.ToLower(rel)) {
		switch tok {
		case "stylesheet", "preconnect", "dns-prefetch", "preload", "modulepreload":
			return true
		}
	}
	return false
}

func (s *signals) headers(hdrs map[string][]string, target string) {
	loadRules()
	for name, vals := range hdrs {
		candidates := headerRules[strings.ToLower(name)]
		if len(candidates) == 0 || len(vals) == 0 {
			continue
		}
		for _, hr := range candidates {
			for _, v := range vals {
				if hr.pattern == "*" || strings.Contains(strings.ToLower(v), hr.pattern) {
					s.add(hr.rule, evidence("header", hr.Value, "directed", target, c.MethodPattern))
					break
				}
			}
		}
	}
}

func (s *signals) page(doc *htmlx.Node, hdrs map[string][]string, target string) {
	s.headers(hdrs, target)
	if doc == nil {
		return
	}
	page, err := url.Parse(target)
	if err != nil {
		return
	}
	base, pageHost := doc.BaseURL(page), page.Hostname()
	var visit func(*htmlx.Node)
	visit = func(n *htmlx.Node) {
		if n.Type == htmlx.ElementNode {
			var srcAttr, hrefAttr, relAttr, metaName, metaContent string
			for _, a := range n.Attrs {
				switch a.Key {
				case "id":
					if matched := domIDRules[strings.ToLower(a.Val)]; len(matched) > 0 {
						for _, r := range matched {
							s.add(r, evidence("dom", r.Value, "directed", target, c.MethodHTML))
						}
					}
				case "src":
					srcAttr = a.Val
				case "href":
					hrefAttr = a.Val
				case "rel":
					relAttr = a.Val
				case "name":
					metaName = a.Val
				case "content":
					metaContent = a.Val
				}
				if matched := domAttrRules[a.Key]; len(matched) > 0 {
					for _, r := range matched {
						s.add(r, evidence("dom", r.Value, "directed", target, c.MethodHTML))
					}
				}
				for _, pr := range domAttrPrefix {
					if strings.HasPrefix(a.Key, pr.prefix) {
						s.add(pr.rule, evidence("dom", pr.Value, "directed", target, c.MethodHTML))
					}
				}
			}
			switch n.Tag {
			case "meta":
				if strings.EqualFold(metaName, "generator") && metaContent != "" {
					genLower := strings.ToLower(metaContent)
					for _, r := range generatorRules {
						if strings.HasPrefix(genLower, strings.ToLower(r.Value)) {
							s.add(r, evidence("name", r.Value, "directed", target, c.MethodHTML))
						}
					}
				}
			case "script", "iframe":
				if srcAttr != "" {
					s.matchAssetURL(srcAttr, target, base, pageHost)
				}
			case "link":
				if hrefAttr != "" && linkAssetRel(relAttr) {
					s.matchAssetURL(hrefAttr, target, base, pageHost)
				}
			}
		}
		for _, child := range n.Children {
			visit(child)
		}
	}
	visit(doc)
}

func (s *signals) matchAssetURL(raw, target string, base *url.URL, pageHost string) {
	u, err := base.Parse(strings.TrimSpace(raw))
	if err != nil || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return
	}
	host := strings.ToLower(u.Hostname())
	for domain := host; domain != ""; _, domain, _ = strings.Cut(domain, ".") {
		for _, r := range assetRules[domain] {
			s.add(r, evidence("name", r.Value, "directed", target, c.MethodHTML))
		}
	}
	// A partner's asset path describes the partner, not the page.
	if !textx.SameSite(host, pageHost) {
		return
	}
	if path := strings.ToLower(u.Path); path != "" {
		for _, r := range pathRules {
			if strings.Contains(path, r.Value) {
				s.add(r, evidence("path", r.Value, "directed", target, c.MethodHTML))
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
	loadRules()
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
			for _, rule := range mxRules {
				if !suffix(host, rule.Value) {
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
		found.page(doc, home.Header, home.FinalURL)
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
		slots := make(chan struct{}, 4)
		for i, l := range links {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				responses[i], errs[i] = get(ctx, env, "directed", l)
			})
		}
		wg.Wait()
		for i, p := range responses {
			if errs[i] != nil {
				r.Warn(errs[i].Error(), true)
				continue
			}
			found.page(htmlx.Parse(p.Body, p.Get("Content-Type")), p.Header, p.FinalURL)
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
