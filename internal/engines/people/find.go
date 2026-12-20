package people

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	li "github.com/chrisblaschke/wirecall/internal/engines/linkedin"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

func get(ctx context.Context, net c.Net, src, u string, dst any) error {
	r, err := net.Fetch(ctx, c.HTTPRequest{Source: src, URL: u, Header: map[string]string{"Accept": "application/json"}})
	if err != nil {
		return err
	}
	if r.Status == 404 {
		return c.NotFoundError("public record not found")
	}
	if err := webpage.CheckHTML(r); err != nil {
		return err
	}
	if r.Status != 200 {
		return fmt.Errorf("%s HTTP %d", src, r.Status)
	}
	return json.Unmarshal(r.Body, dst)
}
func attested(p c.Person, src, u string) c.Person {
	p.Evidence = li.Evidence(p, src, u, c.MethodAPI)
	return p
}

func researchers(ctx context.Context, net c.Net, src, q string) ([]c.Person, error) {
	var out []c.Person
	if src == oa.ID {
		u := alex + "/authors?search=" + url.QueryEscape(q) + "&per-page=10"
		var data struct {
			Results []struct {
				ID, ORCID    string
				Name         string `json:"display_name"`
				Affiliations []struct {
					Name string `json:"display_name"`
				} `json:"last_known_institutions"`
			}
		}
		if err := get(ctx, net, src, u, &data); err != nil {
			return nil, err
		}
		for _, v := range data.Results {
			p := c.Person{Name: v.Name, Profiles: map[string]string{"openalex": v.ID}}
			if v.ORCID != "" {
				p.Profiles["orcid"] = v.ORCID
			}
			if len(v.Affiliations) > 0 {
				p.Company = v.Affiliations[0].Name
			}
			out = append(out, attested(p, src, u))
		}
	} else {
		u := orcid + "/v3.0/expanded-search/?q=" + url.QueryEscape(q) + "&rows=10"
		var data struct {
			Results []struct {
				ID           string   `json:"orcid-id"`
				First        string   `json:"given-names"`
				Last         string   `json:"family-names"`
				Institutions []string `json:"institution-name"`
			} `json:"expanded-result"`
		}
		if err := get(ctx, net, src, u, &data); err != nil {
			return nil, err
		}
		for _, v := range data.Results {
			if v.ID == "" {
				continue
			}
			p := c.Person{
				Name:      strings.TrimSpace(v.First + " " + v.Last),
				FirstName: v.First,
				LastName:  v.Last,
				Profiles:  map[string]string{"orcid": nonEgressURIs.orcid + v.ID},
			}
			if len(v.Institutions) > 0 {
				p.Company = v.Institutions[0]
			}
			out = append(out, attested(p, src, u))
		}
	}
	return out, nil
}

func discover(ctx context.Context, in c.Input, env c.Env, r *c.EngineResult, knownGitHub string) ([]c.Person, error) {
	n := name(in)
	q := n
	for _, k := range []string{"company", "domain", "title", "location"} {
		if v := in.String(k); v != "" {
			q = strings.TrimSpace(q + " " + v)
		}
	}
	var tasks []lookup
	if in.UseSource(wd) && n != "" {
		tasks = append(tasks, lookup{src: wd.ID, run: func() ([]c.Person, error) { a, _, err := li.Wiki(ctx, env.Net, n, false, false); return a, err }})
	}
	if in.UseSource(gh) && knownGitHub == "" {
		tasks = append(tasks, lookup{src: gh.ID, run: func() ([]c.Person, error) { return searchGitHub(ctx, env.Net, in) }})
	}
	for _, src := range []c.SourceSpec{oa, oc} {
		if n != "" && in.UseSource(src) {
			tasks = append(tasks, lookup{src: src.ID, run: func() ([]c.Person, error) { return researchers(ctx, env.Net, src.ID, n) }})
		}
	}
	if engines, ok := li.IndexSources(in, env); ok {
		tasks = append(tasks, lookup{src: "index", report: func() ([]c.Person, c.SearchReport, error) {
			rep, err := env.Search.SearchDetailed(ctx, c.SearchQuery{Query: "site:linkedin.com/in " + q, Limit: 20, Engines: engines})
			var out []c.Person
			for _, h := range rep.Hits {
				if p := li.PersonFromHit(h); p.LinkedInURL != "" {
					out = append(out, p)
				}
			}
			return out, rep, err
		}})
	}
	if d := in.String("domain"); d != "" {
		for _, path := range []string{"/team", "/about"} {
			tasks = append(tasks, lookup{src: "directed", run: func() ([]c.Person, error) {
				return site(ctx, env.Net, "directed", "https://"+strings.ToLower(d)+path, true)
			}})
		}
	}
	if len(tasks) == 0 {
		return nil, c.UsageError("no eligible people search sources")
	}
	return gather(r, tasks)
}

func site(ctx context.Context, net c.Net, src, u string, team bool) ([]c.Person, error) {
	res, err := net.Fetch(ctx, c.HTTPRequest{Source: src, URL: u})
	if err != nil {
		return nil, err
	}
	if res.Status != 404 {
		if err := webpage.CheckHTML(res); err != nil {
			return nil, err
		}
	}
	if res.Status != 200 {
		return nil, fmt.Errorf("profile page HTTP %d", res.Status)
	}
	u = cmp.Or(res.FinalURL, u)
	doc := htmlx.Parse(res.Body, "")
	var out []c.Person
	graph := htmlx.Entities(doc)
	nodes := graph.Nodes
	heading := doc.First("h1,.p-name").Text()
	if !team {
		nodes = []map[string]any{graph.Select(u, heading, "Person")}
	}
	for _, v := range nodes {
		if htmlx.HasType(v, "Person") {
			p := li.PersonFromLD(graph, v, src, u)
			for _, raw := range p.SameAs {
				link(&p, raw)
			}
			p.Evidence = li.Evidence(p, src, u, c.MethodJSONLD)
			out = append(out, p)
		}
	}
	if team {
		for _, node := range doc.Find(".team-member,.person,.member,[itemtype*=Person],article") {
			p := c.Person{
				Name:  cmp.Or(node.First("[itemprop=name],.name,.p-name").Text(), node.First("h2,h3,h4").Text()),
				Title: cmp.Or(node.First("[itemprop=jobTitle],.title,.role,.job-title").Text(), node.First("p").Text()),
			}
			if p.Name == "" {
				continue
			}
			for _, a := range htmlx.ExtractLinks(node, u) {
				if k, _ := identify(a.URL); k == "linkedin" || k == "github" {
					link(&p, a.URL)
				}
			}
			if node.Tag == "article" && p.LinkedInURL == "" && len(p.Profiles) == 0 && !personCard(node) {
				continue
			}
			p.Evidence = li.Evidence(p, src, u, c.MethodHTML)
			out = append(out, p)
		}
		return out, nil
	}
	p := c.Person{Website: u, Name: cmp.Or(heading, doc.First("[itemprop=name]").Text())}
	for _, a := range doc.Find("a[rel~=me],link[rel~=me]") {
		href, _ := a.Attr("href")
		link(&p, href)
	}
	p.Evidence = li.Evidence(p, src, u, c.MethodHTML)
	if len(out) == 1 {
		li.MergePerson(&out[0], p)
		return out, nil
	}
	if p.Name == "" && len(p.SameAs) == 0 {
		return nil, nil
	}
	return []c.Person{p}, nil
}

func personCard(n *htmlx.Node) bool {
	typ, _ := n.Attr("itemtype")
	if strings.Contains(typ, "Person") || n.First("[itemprop=name],[itemprop=jobTitle],.name,.role,.p-name,.job-title") != nil {
		return true
	}
	cls, _ := n.Attr("class")
	for token := range strings.FieldsSeq(cls) {
		switch token {
		case "team-member", "person", "member", "personnel-card", "person-card", "staff-card":
			return true
		}
	}
	return false
}

func link(p *c.Person, raw string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return
	}
	kind, value := identify(raw)
	switch kind {
	case "linkedin":
		p.LinkedInURL = value
	case "github":
		if p.Profiles == nil {
			p.Profiles = map[string]string{}
		}
		p.Profiles["github"] = raw
	}
	if !slices.Contains(p.SameAs, raw) {
		p.SameAs = append(p.SameAs, raw)
	}
}

func equal(a, b string) bool {
	return a != "" && strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// Only explicit identity links count. Names, employers and addresses
// supplied in a bio can all be copied by a different account.
func identityKeys(p c.Person) map[string]bool {
	keys := map[string]bool{}
	add := func(raw string) {
		key := textx.URLKey(raw)
		if key == "" {
			return
		}
		if strings.HasPrefix(key, nonEgressURIs.github) || strings.HasPrefix(key, textx.URLKey(linkedin)+"/in/") {
			key = strings.ToLower(key)
		}
		keys[key] = true
	}
	add(p.LinkedInURL)
	for _, raw := range p.SameAs {
		add(raw)
	}
	for _, platform := range []string{"github", "wikidata", "orcid", "openalex"} {
		if v := strings.TrimSpace(p.Profiles[platform]); v != "" {
			if !strings.Contains(v, "://") {
				switch platform {
				case "orcid":
					v = nonEgressURIs.orcid + v
				case "github":
					v = nonEgressURIs.github + v
				}
			}
			keys[platform+":"+v] = true
			add(v)
		}
	}
	return keys
}

func matches(a, b c.Person) bool {
	return overlaps(identityKeys(a), identityKeys(b))
}

func overlaps(keys, other map[string]bool) bool {
	for key := range other {
		if keys[key] {
			return true
		}
	}
	return false
}

func rank(persons []c.Person, in c.Input) []c.Person {
	type group struct {
		person c.Person
		keys   map[string]bool
	}
	var groups []group
	for _, p := range persons {
		if p.Name == "" && len(p.Profiles) == 0 {
			continue
		}
		// A team page may connect two previously separate profiles.
		ids := identityKeys(p)
		first := -1
		for i := 0; i < len(groups); i++ {
			if !overlaps(groups[i].keys, ids) {
				continue
			}
			if first < 0 {
				first = i
				maps.Copy(groups[i].keys, ids)
				li.MergePerson(&groups[i].person, p)
			} else {
				li.MergePerson(&groups[first].person, groups[i].person)
				maps.Copy(groups[first].keys, groups[i].keys)
				groups = slices.Delete(groups, i, i+1)
				i--
			}
		}
		if first < 0 {
			groups = append(groups, group{p, ids})
		}
	}
	out := make([]c.Person, len(groups))
	for i, g := range groups {
		out[i] = g.person
		out[i].Confidence = confidence(g.person, in)
	}
	slices.SortStableFunc(out, func(a, b c.Person) int { return cmp.Compare(b.Confidence, a.Confidence) })
	return out
}

func confidence(p c.Person, in c.Input) float64 {
	sources := map[string]bool{}
	for _, ev := range p.Evidence {
		sources[ev.Source] = true
	}
	score := .22 + .13*float64(len(sources))
	if equal(p.Name, name(in)) {
		score += .16
	}
	if equal(strings.TrimPrefix(p.Company, "@"), in.String("company")) {
		score += .19
	}
	if equal(p.Title, in.String("title")) {
		score += .08
	}
	if equal(p.Location, in.String("location")) {
		score += .07
	}
	if sources["directed"] {
		score += .12
	}
	if len(sources) == 1 && sources[gh.ID] {
		return min(.45, score)
	}
	return min(.98, score)
}

func searchGitHub(ctx context.Context, net c.Net, in c.Input) ([]c.Person, error) {
	q := name(in)
	if q != "" {
		q += " in:fullname"
	}
	if v := in.String("location"); v != "" {
		q += ` location:"` + v + `"`
	}
	if q == "" {
		q = cmp.Or(in.String("company"), in.String("domain"))
	}
	u := github + "/search/users?q=" + url.QueryEscape(q) + "&per_page=5"
	var data struct{ Items []githubUser }
	if err := get(ctx, net, gh.ID, u, &data); err != nil {
		return nil, err
	}
	users := data.Items[:min(len(data.Items), 5)]
	out := make([]c.Person, len(users))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	errs := make([]error, len(users))
	for i, v := range users {
		if !userRE.MatchString(v.Login) {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			out[i] = v.person(u)
			if v.Name == "" {
				p, err := account(ctx, net, v.Login)
				if err == nil {
					out[i] = p
				} else {
					errs[i] = err
				}
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return out, err
		}
	}
	return out, nil
}
