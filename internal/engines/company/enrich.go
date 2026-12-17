package company

import (
	"cmp"
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

type profile struct {
	c.Company
	tech   signals
	people []c.Person
}

func (p *profile) set(field string, dst *string, v, source, target, method string) {
	if *dst != "" || v == "" {
		return
	}
	*dst = v
	p.Evidence = append(p.Evidence, evidence(field, v, source, target, method))
}

func (p *profile) social(raw, src, target, method string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path == "" || u.Path == "/" {
		return
	}
	host := strings.TrimPrefix(strings.ToLower(u.Host), "www.")
	key := map[string]string{"github.com": "github", "linkedin.com": "linkedin", "x.com": "x", "twitter.com": "x", "youtube.com": "youtube", "instagram.com": "instagram", "facebook.com": "facebook", "bsky.app": "bluesky"}[host]
	if key == "" || p.Socials[key] != "" {
		return
	}
	if key == "linkedin" {
		if !strings.HasPrefix(u.Path, "/company/") {
			return
		}
		p.set("linkedin_url", &p.LinkedInURL, raw, src, target, method)
	}
	p.Socials[key] = raw
	p.Evidence = append(p.Evidence, evidence("socials."+key, raw, src, target, method))
}

func (p *profile) page(resp *c.HTTPResponse, in c.Input) {
	target := resp.FinalURL
	doc := htmlx.Parse(resp.Body, resp.Get("Content-Type"))
	meta := htmlx.ExtractMeta(doc, target)
	if includes(in, "tech") {
		p.tech.page(doc, resp.Header, target)
	}
	for _, entry := range htmlx.ExtractJSONLD(doc) {
		switch str(entry, "@type") {
		case "Organization", "Corporation", "LocalBusiness", "EducationalOrganization":
			if includes(in, "overview") {
				set := func(k string, dst *string, v string) { p.set(k, dst, v, "directed", target, c.MethodJSONLD) }
				set("name", &p.Name, str(entry, "name", "legalName"))
				set("description", &p.Description, str(entry, "description"))
				set("founded", &p.Founded, str(entry, "foundingDate"))
				set("headquarters", &p.Headquarters, str(entry, "address.addressLocality", "address"))
				if logo := str(entry, "logo", "logo.url"); logo != "" {
					if base, err := url.Parse(target); err == nil {
						if link, err := base.Parse(logo); err == nil && (link.Scheme == "https" || link.Scheme == "http") {
							set("logo_url", &p.LogoURL, link.String())
						}
					}
				}
			}
			if includes(in, "social") {
				p.social(str(entry, "sameAs"), "directed", target, c.MethodJSONLD)
				aliases, _ := entry["sameAs"].([]any)
				for _, a := range aliases {
					if s, ok := a.(string); ok {
						p.social(s, "directed", target, c.MethodJSONLD)
					}
				}
			}
		case "Person":
			if name := str(entry, "name"); includes(in, "people") && name != "" && len(p.people) < 50 {
				p.people = append(p.people, c.Person{Name: name, Title: str(entry, "jobTitle"), Website: str(entry, "url"), Confidence: .9, Evidence: []c.Evidence{evidence("name", name, "directed", target, c.MethodJSONLD)}})
			}
		}
	}
	if includes(in, "overview") {
		p.set("name", &p.Name, cmp.Or(meta.SiteName, meta.Title), "directed", target, c.MethodHTML)
		p.set("description", &p.Description, meta.Description, "directed", target, c.MethodHTML)
		for _, f := range []struct{ k, v string }{{"favicon", meta.Favicon}, {"theme_color", meta.Other["theme-color"]}} {
			if f.v != "" {
				p.Evidence = append(p.Evidence, evidence(f.k, f.v, "directed", target, c.MethodHTML))
			}
		}
	}
	if includes(in, "social") {
		for _, l := range htmlx.ExtractLinks(doc, target) {
			p.social(l.URL, "directed", target, c.MethodHTML)
		}
	}
}

func enrich(ctx context.Context, env c.Env, in c.Input, r *c.EngineResult) {
	name := in.String("company")
	u := companyURL(name)
	p := profile{Company: c.Company{Socials: map[string]string{}}}
	if u != nil {
		p.Domain = u.Host
		p.URL = "https://" + u.Host + "/"
		name = slug(p.Domain)
	}
	e := Engine{Kind: "enrich"}
	var wg sync.WaitGroup
	type pageResult struct {
		resp *c.HTTPResponse
		err  error
	}
	var pages [2]pageResult
	var info mailInfo
	var wikiData c.Company
	var wikiErr, historyErr, secErr, gleifErr error
	var secRows, leiRows []c.FilingRecord
	var history [][]string
	var ghData struct {
		Name, Description, Location string
		Followers                   int
		Avatar                      string `json:"avatar_url"`
	}
	var ghTarget string
	var ghErr error
	var ghFetched bool
	openings := c.NewResult("company jobs")
	if u != nil {
		if includes(in, "tech") || includes(in, "dns") {
			wg.Go(func() { info = mail(ctx, env, u.Hostname()) })
		}
		if includes(in, "overview") || includes(in, "social") || includes(in, "people") || includes(in, "tech") {
			wg.Go(func() {
				var pageWG sync.WaitGroup
				for i, path := range []string{"", "about"} {
					pageWG.Go(func() { pages[i].resp, pages[i].err = get(ctx, env, "directed", p.URL+path) })
				}
				pageWG.Wait()
				if e.active(in, "github") && includes(in, "social") {
					if org := findGitHubOrg(pages[0].resp, pages[1].resp); org != "" {
						ghTarget = github + "/orgs/" + org
						ghFetched = true
						ghErr = readJSON(ctx, env, "github", ghTarget, &ghData)
					}
				}
			})
		}
	}
	if e.active(in, "wikidata") {
		wg.Go(func() { wikiData, wikiErr = wikidata(ctx, env, name, p.Domain) })
	}
	if e.active(in, "wayback") {
		wg.Go(func() {
			target := archive + "/cdx/search/cdx?" + url.Values{"url": {p.Domain}, "output": {"json"}, "fl": {"timestamp"}}.Encode()
			historyErr = readJSON(ctx, env, "wayback", target, &history)
		})
	}
	if e.active(in, "sec-edgar") {
		wg.Go(func() { secRows, secErr = secRecords(ctx, env, name, c.Input{Limit: 1}) })
	}
	if e.active(in, "gleif") {
		wg.Go(func() { leiRows, gleifErr = leiRecords(ctx, env, name, 1) })
	}
	if includes(in, "jobs") {
		wg.Go(func() {
			j := c.Input{Args: map[string]any{"company": in.String("company")}, Sources: in.Sources, Limit: 10000}
			jobs(ctx, env, j, &openings)
		})
	}
	wg.Wait()
	var failed error
	warn := func(err error) {
		if err != nil {
			failed = err
			r.Warn(err.Error(), true)
		}
	}
	for _, page := range pages {
		warn(page.err)
		if page.resp != nil {
			p.page(page.resp, in)
		}
	}
	warn(wikiErr)
	warn(historyErr)
	warn(secErr)
	warn(gleifErr)
	if wikiData.WikidataID != "" {
		p.WikidataID = wikiData.WikidataID
		target := wiki + "/wiki/" + p.WikidataID
		p.Evidence = append(p.Evidence, evidence("wikidata_id", p.WikidataID, "wikidata", target, c.MethodAPI))
		if includes(in, "overview") {
			set := func(k string, dst *string, v string) { p.set(k, dst, v, "wikidata", target, c.MethodAPI) }
			set("name", &p.Name, wikiData.Name)
			set("url", &p.URL, wikiData.URL)
			set("description", &p.Description, wikiData.Description)
			set("founded", &p.Founded, wikiData.Founded)
			set("headquarters", &p.Headquarters, wikiData.Headquarters)
		}
		if includes(in, "social") {
			p.social(wikiData.LinkedInURL, "wikidata", target, c.MethodAPI)
		}
	}
	if ghFetched {
		if ghErr != nil {
			warn(ghErr)
		} else {
			p.set("name", &p.Name, ghData.Name, "github", ghTarget, c.MethodAPI)
			p.set("description", &p.Description, ghData.Description, "github", ghTarget, c.MethodAPI)
			p.set("logo_url", &p.LogoURL, ghData.Avatar, "github", ghTarget, c.MethodAPI)
			p.Followers = ghData.Followers
			p.Evidence = append(p.Evidence, evidence("followers", strconv.Itoa(ghData.Followers), "github", ghTarget, c.MethodAPI))
		}
	} else if e.active(in, "github") && p.Socials["github"] != "" {
		u, _ := url.Parse(p.Socials["github"])
		org := strings.Trim(u.Path, "/")
		if validSlug.MatchString(org) {
			target := github + "/orgs/" + org
			if err := readJSON(ctx, env, "github", target, &ghData); err != nil {
				warn(err)
			} else {
				p.set("name", &p.Name, ghData.Name, "github", target, c.MethodAPI)
				p.set("description", &p.Description, ghData.Description, "github", target, c.MethodAPI)
				p.set("logo_url", &p.LogoURL, ghData.Avatar, "github", target, c.MethodAPI)
				p.Followers = ghData.Followers
				p.Evidence = append(p.Evidence, evidence("followers", strconv.Itoa(ghData.Followers), "github", target, c.MethodAPI))
			}
		}
	}
	for _, err := range info.errors {
		warn(err)
	}
	if includes(in, "dns") {
		p.MailProvider = info.provider
		p.Evidence = append(p.Evidence, info.evidence...)
	}
	if includes(in, "tech") {
		p.Tech = append(p.tech, info.signals...)
	}
	if len(secRows) > 0 {
		row := secRows[0]
		p.set("cik", &p.CIK, row.CIK, "sec-edgar", row.URL, c.MethodAPI)
		p.set("ticker", &p.Ticker, row.Ticker, "sec-edgar", row.URL, c.MethodAPI)
	}
	if len(leiRows) > 0 {
		row := leiRows[0]
		p.set("lei", &p.LEI, row.LEI, "gleif", row.URL, c.MethodAPI)
	}
	if len(history) > 1 {
		for _, row := range history[1:] {
			if len(row) > 0 && row[0] != "" && (p.FirstSeen == "" || row[0] < p.FirstSeen) {
				p.FirstSeen = row[0]
			}
		}
		p.Evidence = append(p.Evidence, evidence("history.snapshots", strconv.Itoa(len(history)-1), "wayback", archive, c.MethodAPI), evidence("first_seen", p.FirstSeen, "wayback", archive, c.MethodAPI))
	}
	if openings.Error == nil && openings.Partial {
		for _, msg := range openings.Warnings {
			r.Warn(msg, true)
		}
	}
	if openings.Error != nil {
		warn(openings.Error)
	}
	r.Sources = append(r.Sources, openings.Sources...)
	if openings.Count > 0 {
		first := openings.Items[0].(c.Job)
		p.OpenJobs = openings.Count
		p.ATS = first.Source
		p.Evidence = append(p.Evidence, evidence("open_jobs", strconv.Itoa(p.OpenJobs), p.ATS, first.Evidence[0].URL, c.MethodAPI))
	}
	if failed != nil && len(p.Evidence)+len(p.Tech)+len(p.people) == 0 {
		r.Fail(failed)
		return
	}
	if u == nil && len(p.Evidence) == 0 && len(p.Tech) == 0 && len(p.people) == 0 {
		r.Fail(c.NotFoundError("no matching company found"))
		return
	}
	if len(p.Evidence) > 0 || len(p.Tech) > 0 {
		p.Confidence = .85
	}
	r.Add(p.Company)
	for _, person := range p.people {
		r.Add(person)
	}
}

func findGitHubOrg(resps ...*c.HTTPResponse) string {
	for _, resp := range resps {
		if resp == nil {
			continue
		}
		tmp := profile{Company: c.Company{Socials: map[string]string{}}}
		doc := htmlx.Parse(resp.Body, resp.Get("Content-Type"))
		for _, entry := range htmlx.ExtractJSONLD(doc) {
			switch str(entry, "@type") {
			case "Organization", "Corporation", "LocalBusiness", "EducationalOrganization":
				tmp.social(str(entry, "sameAs"), "directed", resp.FinalURL, c.MethodJSONLD)
				if aliases, ok := entry["sameAs"].([]any); ok {
					for _, a := range aliases {
						if s, ok := a.(string); ok {
							tmp.social(s, "directed", resp.FinalURL, c.MethodJSONLD)
						}
					}
				}
			}
		}
		if tmp.Socials["github"] == "" {
			for _, l := range htmlx.ExtractLinks(doc, resp.FinalURL) {
				tmp.social(l.URL, "directed", resp.FinalURL, c.MethodHTML)
				if tmp.Socials["github"] != "" {
					break
				}
			}
		}
		if raw := tmp.Socials["github"]; raw != "" {
			if parsed, err := url.Parse(raw); err == nil {
				if org := strings.Trim(parsed.Path, "/"); validSlug.MatchString(org) {
					return org
				}
			}
		}
	}
	return ""
}

func wikidata(ctx context.Context, env c.Env, name, domain string) (c.Company, error) {
	var result struct {
		Search []struct{ ID, Label, Description string }
	}
	v := url.Values{"action": {"wbsearchentities"}, "search": {name}, "language": {"en"}, "format": {"json"}, "limit": {"5"}}
	if err := readJSON(ctx, env, "wikidata", wiki+"/w/api.php?"+v.Encode(), &result); err != nil {
		return c.Company{}, err
	}
	var ids []string
	for _, hit := range result.Search {
		if validSlug.MatchString(hit.ID) {
			ids = append(ids, hit.ID)
		}
	}
	if len(ids) == 0 {
		return c.Company{}, nil
	}
	v = url.Values{"action": {"wbgetentities"}, "ids": {strings.Join(ids, "|")}, "props": {"claims"}, "format": {"json"}}
	var data struct {
		Entities map[string]struct {
			Claims map[string][]struct {
				MainSnak struct{ DataValue struct{ Value any } }
			}
		}
	}
	if err := readJSON(ctx, env, "wikidata", wiki+"/w/api.php?"+v.Encode(), &data); err != nil {
		return c.Company{}, err
	}
	for _, hit := range result.Search {
		claims := data.Entities[hit.ID].Claims
		claim := func(id, k string) string {
			rows := claims[id]
			if len(rows) == 0 {
				return ""
			}
			val := rows[0].MainSnak.DataValue.Value
			if s, ok := val.(string); ok {
				return s
			}
			obj, _ := val.(map[string]any)
			return str(obj, k)
		}
		site := claim("P856", "")
		if domain != "" {
			u, err := url.Parse(site)
			if err != nil || !strings.EqualFold(strings.TrimPrefix(u.Hostname(), "www."), strings.TrimPrefix(domain, "www.")) {
				continue
			}
		} else if !strings.EqualFold(hit.Label, name) || site == "" {
			continue
		}
		company := c.Company{WikidataID: hit.ID, Name: hit.Label, URL: site, Description: hit.Description}
		if linkedinID := claim("P4264", ""); linkedinID != "" {
			company.LinkedInURL = linkedin + "/company/" + url.PathEscape(linkedinID)
		}
		if date := strings.TrimPrefix(claim("P571", "time"), "+"); len(date) >= 4 {
			company.Founded = date[:4]
		}
		if loc := claim("P159", "id"); validSlug.MatchString(loc) {
			var places struct {
				Entities map[string]struct {
					Labels map[string]struct{ Value string }
				}
			}
			q := url.Values{"action": {"wbgetentities"}, "ids": {loc}, "props": {"labels"}, "languages": {"en"}, "format": {"json"}}
			if err := readJSON(ctx, env, "wikidata", wiki+"/w/api.php?"+q.Encode(), &places); err != nil {
				return company, err
			}
			company.Headquarters = places.Entities[loc].Labels["en"].Value
		}
		return company, nil
	}
	return c.Company{}, nil
}
