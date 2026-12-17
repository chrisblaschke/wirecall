package webpage

import (
	"cmp"
	"context"
	"encoding/xml"
	"fmt"
	"net/url"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

type crawler struct {
	ctx    context.Context
	net    contracts.Net
	in     contracts.Input
	seed   *url.URL
	res    *contracts.EngineResult
	rules  map[string]*textx.Robots // nil for unavailable origins; fail closed
	listed map[string]bool
	limit  int
}

func crawl(ctx context.Context, in contracts.Input, env contracts.Env, raw string, res *contracts.EngineResult) {
	seed, _ := url.Parse(raw)
	c := crawler{ctx: ctx, net: env.Net, in: in, seed: seed, res: res, rules: map[string]*textx.Robots{}, listed: map[string]bool{}, limit: in.Limit}
	if c.limit <= 0 {
		c.limit = Map.Spec().DefaultLimit
	}
	c.limit = min(c.limit, Map.Spec().MaxLimit)
	robots, err := c.robots(seed)
	if err != nil {
		report(res, contracts.HTTPRequest{URL: raw, Source: "directed"}, err, 0)
		res.Fail(err)
		return
	}
	crawlPages := !in.Bool("sitemap-only", false) && c.allowed(raw)
	if !crawlPages && !in.Bool("sitemap-only", false) {
		res.Warn("seed excluded by filters or robots.txt", false)
	}
	if crawlPages {
		c.add(contracts.PageLink{URL: raw, Internal: true})
	}
	seeds := robots.Sitemaps
	if len(seeds) == 0 {
		seeds = []string{seed.Scheme + "://" + seed.Host + "/sitemap.xml"}
	}
	c.sitemaps(seeds)
	if crawlPages && res.Count < c.limit && res.OK {
		c.bfs(raw, in.Int("depth", 2))
	}
	if ctx.Err() != nil {
		if res.Count == 0 {
			res.Fail(ctx.Err())
		} else {
			res.Warn("map incomplete: "+ctx.Err().Error(), true)
		}
	}
	var failure error
	if res.Error != nil {
		failure = res.Error
	}
	report(res, contracts.HTTPRequest{URL: raw, Source: "directed"}, failure, res.Count)
}

func (c *crawler) get(raw string) (*contracts.HTTPResponse, error) {
	return fetch(c.ctx, c.net, contracts.HTTPRequest{Source: "directed", Method: "GET", UA: contracts.UABot, URL: raw})
}

func (c *crawler) robots(u *url.URL) (*textx.Robots, error) {
	origin := u.Scheme + "://" + strings.ToLower(u.Host)
	if rules, ok := c.rules[origin]; ok {
		if rules == nil {
			return nil, fmt.Errorf("robots.txt unavailable")
		}
		return rules, nil
	}
	if len(c.rules) >= 12 {
		return nil, fmt.Errorf("robots origin limit reached")
	}
	c.rules[origin] = nil
	r, err := c.get(origin + "/robots.txt")
	var rules textx.Robots
	if err == nil {
		rules = textx.ParseRobots(string(r.Body), "wirecall-bot")
	} else if r != nil && (r.Status == 404 || r.Status == 410) {
		// Missing file: no restrictions.
	} else if !c.in.Bool("ignore-robots", false) || contracts.ErrorFrom(err).ExitCode == contracts.ExitUpstreamRefused {
		return nil, err
	}
	c.rules[origin] = &rules
	return &rules, nil
}

func (c *crawler) allowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || !textx.SameSite(u.Hostname(), c.seed.Hostname()) {
		return false
	}
	if filter := c.in.String("exclude"); filter != "" && strings.Contains(raw, filter) {
		return false
	}
	if c.in.Bool("ignore-robots", false) {
		return true
	}
	rules, err := c.robots(u)
	if err != nil {
		if !c.res.Partial {
			c.res.Warn("skipped site: "+err.Error(), true)
		}
		return false
	}
	return rules.Allowed(raw)
}

func (c *crawler) add(l contracts.PageLink) {
	if !strings.Contains(l.URL, c.in.String("include")) || c.res.Count >= c.limit {
		return
	}
	key := textx.URLKey(l.URL)
	if key == "" || c.listed[key] {
		return
	}
	c.listed[key] = true
	l.Internal = true
	c.res.Add(l)
}

type sitemap struct {
	XMLName  xml.Name
	URLs     []string `xml:"url>loc"`
	Children []string `xml:"sitemap>loc"`
}

func (c *crawler) sitemaps(queue []string) {
	seen := map[string]bool{}
	for len(queue) > 0 && len(seen) < 12 && c.res.Count < c.limit && c.ctx.Err() == nil {
		raw := strings.TrimSpace(queue[0])
		queue = queue[1:]
		if seen[raw] || !c.allowed(raw) {
			continue
		}
		seen[raw] = true
		r, err := c.get(raw)
		if err != nil {
			if contracts.ErrorFrom(err).ExitCode == contracts.ExitUpstreamRefused {
				c.res.Fail(err)
				return
			}
			if r == nil || r.Status != 404 || c.in.Bool("sitemap-only", false) {
				c.res.Warn("sitemap: "+err.Error(), true)
			}
			continue
		}
		var sm sitemap
		if err := xml.Unmarshal(r.Body, &sm); err != nil || sm.XMLName.Local != "urlset" && sm.XMLName.Local != "sitemapindex" {
			c.res.Warn("invalid or incomplete sitemap", true)
			continue
		}
		queue = append(queue, sm.Children...)
		for _, entry := range sm.URLs {
			if c.res.Count >= c.limit {
				break
			}
			entry = strings.TrimSpace(entry)
			if c.allowed(entry) {
				c.add(contracts.PageLink{URL: entry})
			}
		}
	}
}

// Fetch one frontier concurrently; apply rules and enqueue the next frontier
// in document order. This makes output independent of network timing.
func (c *crawler) bfs(raw string, depth int) {
	seen := map[string]bool{textx.URLKey(raw): true}
	frontier := []string{raw}
	remaining := maxPages
	for level := 0; level < depth && len(frontier) > 0 && c.ctx.Err() == nil; level++ {
		if remaining == 0 {
			c.res.Warn("crawl page limit reached", true)
			return
		}
		frontier = frontier[:min(len(frontier), remaining)]
		remaining -= len(frontier)
		type page struct {
			links []htmlx.Link
			err   error
		}
		pages := make([]page, len(frontier))
		parallel(len(frontier), func(i int) {
			r, err := c.get(frontier[i])
			if err != nil {
				pages[i].err = err
				return
			}
			doc, err := linkDocument(r)
			if err != nil {
				pages[i].err = err
				return
			}
			pages[i].links = htmlx.ExtractLinks(doc, cmp.Or(r.FinalURL, frontier[i]))
		})
		var next []string
		for _, p := range pages {
			if p.err != nil {
				c.res.Warn("crawl: "+p.err.Error(), true)
				if level == 0 && c.res.Count <= 1 {
					c.res.Fail(p.err)
				}
				if contracts.ErrorFrom(p.err).ExitCode == contracts.ExitUpstreamRefused {
					return
				}
				continue
			}
			for _, link := range p.links {
				key := textx.URLKey(link.URL)
				if key == "" || seen[key] || link.NoFollow || !c.allowed(link.URL) {
					continue
				}
				seen[key] = true
				c.add(contracts.PageLink{URL: link.URL, Text: link.Text, Rel: link.Rel})
				if c.res.Count >= c.limit {
					return
				}
				if len(next) < maxPages {
					next = append(next, link.URL)
				}
			}
		}
		frontier = next
	}
}
