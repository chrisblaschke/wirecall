package email

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

var paths = []string{"/", "/about", "/team", "/contact", "/press", "/.well-known/security.txt", "/humans.txt"}

func domain(in c.Input) string { return strings.ToLower(strings.TrimSpace(in.String("domain"))) }

func candidates(in c.Input) []c.EmailCandidate {
	words := strings.Fields(strings.ToLower(in.String("name")))
	if len(words) < 2 {
		return nil
	}
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) {
				return r
			}
			return -1
		}, s)
	}
	first, last := clean(words[0]), clean(words[len(words)-1])
	if first == "" || last == "" {
		return nil
	}
	initial := string([]rune(first)[0])
	var out []c.EmailCandidate
	seen := map[string]bool{}
	for _, v := range []struct{ local, pattern string }{
		{first + "." + last, "{first}.{last}"}, {first, "{first}"}, {initial + last, "{f}{last}"}, {first + "_" + last, "{first}_{last}"}, {initial + "." + last, "{f}.{last}"}, {last, "{last}"},
	} {
		if seen[v.local] || len(v.local) > 64 {
			continue
		}
		seen[v.local] = true
		a := v.local + "@" + domain(in)
		out = append(out, c.EmailCandidate{Email: a, Pattern: v.pattern, Status: "inferred", Confidence: .25,
			Evidence: []c.Evidence{{Field: "pattern", Value: v.pattern, Source: "input", Method: c.MethodPattern}, {Field: "email", Value: a, Source: "input", Method: c.MethodPattern}}})
	}
	return out
}

type publication struct{ url, source, method, text string }
type page struct {
	pubs []publication
	// Named mailto links or Person JSON-LD can publish an address outside
	// the six inferred patterns. Do not associate arbitrary page neighbors.
	named []string
	err   error
}

func scan(ctx context.Context, net c.Net, u, name string) page {
	resp, err := net.Fetch(ctx, c.HTTPRequest{URL: u, Source: "directed"})
	if err != nil {
		return page{err: err}
	}
	if resp.Status == 404 {
		return page{}
	}
	if resp.Status != 200 {
		return page{err: fmt.Errorf("%s HTTP %d", u, resp.Status)}
	}
	doc := htmlx.Parse(resp.Body, "")
	u = cmp.Or(resp.FinalURL, u)
	var p page
	for _, v := range htmlx.ExtractJSONLD(doc) {
		who, _ := v["name"].(string)
		if v["@type"] != "Person" || !strings.EqualFold(strings.TrimSpace(who), name) {
			continue
		}
		address, _ := v["email"].(string)
		address = strings.TrimPrefix(address, "mailto:")
		p.named = append(p.named, address)
		p.pubs = append(p.pubs, publication{u, "directed", c.MethodJSONLD, address})
	}
	htmlx.SanitizeKeepFooter(doc)
	var b strings.Builder
	b.WriteString(doc.Text())
	for _, a := range doc.Find("a[href]") {
		href, _ := a.Attr("href")
		if strings.HasPrefix(strings.ToLower(href), "mailto:") {
			b.WriteByte(' ')
			address, _, _ := strings.Cut(href[7:], "?")
			b.WriteString(address)
			if strings.EqualFold(a.Text(), name) {
				p.named = append(p.named, address)
			}
		}
	}
	p.pubs = append(p.pubs, publication{u, "directed", c.MethodHTML, b.String()})
	return p
}

var observed = regexp.MustCompile(`(?i)[\pL0-9_%+.'-]+@[a-z0-9.-]+`)

func rank(items []c.EmailCandidate, pages []page, pgp map[string]bool) {
	byAddress := map[string][]c.Evidence{}
	for _, p := range pages {
		for _, pub := range p.pubs {
			for _, a := range observed.FindAllString(pub.text, -1) {
				a = strings.Trim(a, ".'")
				lower := strings.ToLower(a)
				if _, valid := parse(lower); !valid {
					continue
				}
				ev := c.Evidence{Field: "email", Value: a, URL: pub.url, Source: pub.source, Method: pub.method}
				if !slices.Contains(byAddress[lower], ev) {
					byAddress[lower] = append(byAddress[lower], ev)
				}
			}
		}
	}
	// A different employee's published address can support a domain pattern,
	// never the publication of a candidate or its association with a person.
	addresses := make([]string, 0, len(byAddress))
	for a := range byAddress {
		addresses = append(addresses, a)
	}
	slices.Sort(addresses)
	for i := range items {
		item := &items[i]
		if hits := byAddress[item.Email]; len(hits) > 0 {
			item.Published, item.Status, item.Confidence = true, "published", .95
			item.Evidence = append(item.Evidence, hits...)
		} else {
			_, d, _ := strings.Cut(item.Email, "@")
			for _, a := range addresses {
				local, host, _ := strings.Cut(a, "@")
				if host != d {
					continue
				}
				left, right, dot := strings.Cut(local, ".")
				pattern := ""
				switch {
				case dot && right != "" && !strings.Contains(right, "."):
					pattern = "{first}.{last}"
					if len(left) == 1 {
						pattern = "{f}.{last}"
					}
				case strings.Count(local, "_") == 1:
					pattern = "{first}_{last}"
				}
				if item.Pattern == pattern {
					item.Confidence = .5
					ev := byAddress[a][0]
					ev.Field = "pattern"
					ev.Method = c.MethodPattern
					item.Evidence = append(item.Evidence, ev)
					break
				}
			}
		}
		if pgp[item.Email] {
			item.Confidence = max(.55, item.Confidence)
			item.Evidence = append(item.Evidence, c.Evidence{Field: "email", Value: item.Email, Source: key.ID, URL: proofURL(key, item.Email), Method: c.MethodAPI})
		}
		var label c.Evidence
		if item.Published {
			label = byAddress[item.Email][0]
		} else if len(item.Evidence) > 0 {
			label = item.Evidence[0]
		} else {
			continue
		}
		label.Field, label.Value = "status", item.Status
		item.Evidence = append(item.Evidence, label)
		label.Field, label.Value = "published", fmt.Sprint(item.Published)
		item.Evidence = append(item.Evidence, label)
	}
	sortCandidates(items)
}
func sortCandidates(items []c.EmailCandidate) {
	slices.SortStableFunc(items, func(a, b c.EmailCandidate) int {
		if a.Published != b.Published {
			if a.Published {
				return -1
			}
			return 1
		}
		return cmp.Compare(b.Confidence, a.Confidence)
	})
}

func find(ctx context.Context, in c.Input, env c.Env, r *c.EngineResult) {
	items := candidates(in)
	pages := make([]page, len(paths)+1)
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	for i, path := range paths {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			pages[i] = scan(ctx, env.Net, "https://"+domain(in)+path, strings.TrimSpace(in.String("name")))
		})
	}
	var searchRep c.SearchReport
	if env.Search != nil && !in.NoIndex {
		var engines []string
		for _, id := range in.Sources {
			if name, ok := strings.CutPrefix(id, "index."); ok {
				engines = append(engines, name)
			}
		}
		if len(in.Sources) == 0 || len(engines) > 0 {
			wg.Go(func() {
				rep, err := env.Search.SearchDetailed(ctx, c.SearchQuery{Query: `"@` + domain(in) + `"`, Limit: 20, Engines: engines})
				searchRep = rep
				p := &pages[len(paths)]
				if err != nil && len(rep.Warnings) == 0 {
					p.err = err
				}
				for _, h := range rep.Hits {
					if h.URL != "" {
						p.pubs = append(p.pubs, publication{h.URL, "index." + h.Engine, c.MethodIndexSnippet, h.Title + " " + h.Snippet})
					}
				}
			})
		}
	}
	keys := make([]bool, len(items))
	errs := make([]error, len(items))
	if in.UseSource(key) && !in.Bool("no-pgp", false) {
		for i, item := range items {
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				keys[i], errs[i] = checkProof(ctx, env.Net, key, item.Email)
			})
		}
	}
	wg.Wait()
	searchRep.Record(r)
	for _, p := range pages {
		if p.err != nil {
			r.Warn(p.err.Error(), true)
		}
		for _, address := range p.named {
			if len(items) >= 16 {
				break
			}
			address = strings.ToLower(address)
			d, ok := parse(address)
			if !ok || d != domain(in) || observed.FindString(address) != address {
				continue
			}
			if !slices.ContainsFunc(items, func(v c.EmailCandidate) bool { return v.Email == address }) {
				items = append(items, c.EmailCandidate{Email: address})
			}
		}
	}
	pgp := map[string]bool{}
	for i, err := range errs {
		if err != nil {
			r.Warn(err.Error(), true)
		}
		pgp[items[i].Email] = keys[i]
	}
	rank(items, pages, pgp)
	n := in.Limit
	if n <= 0 {
		n = 5
	}
	items = items[:min(n, 10, len(items))]
	if in.Bool("verify", true) {
		addresses := make([]string, len(items))
		for i, v := range items {
			addresses[i] = v.Email
		}
		checks := verify(ctx, in, env, addresses, pgp, r)
		for i := range checks {
			items[i].Check = &checks[i]
		}
	}
	for _, item := range items {
		r.Add(item)
	}
}
