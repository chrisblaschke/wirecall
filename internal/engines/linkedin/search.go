package linkedin

import (
	"cmp"
	"context"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
)

// IndexSources distinguishes default indexes from no selected indexes.
func IndexSources(in c.Input, env c.Env) ([]string, bool) {
	if in.NoIndex || env.Search == nil {
		return nil, false
	}
	var engines []string
	for _, id := range in.Sources {
		if engine, ok := strings.CutPrefix(id, "index."); ok {
			engines = append(engines, engine)
		}
	}
	return engines, len(in.Sources) == 0 || len(engines) > 0
}

type results struct {
	people    []c.Person
	companies []c.Company
	posts     []c.SocialPost
	failure   error
}

func (a *results) addPerson(p c.Person) {
	if p.LinkedInURL == "" {
		return
	}
	for i, old := range a.people {
		if old.LinkedInURL == p.LinkedInURL {
			MergePerson(&a.people[i], p)
			return
		}
	}
	a.people = append(a.people, p)
}
func (a *results) addCompany(org c.Company) {
	if org.LinkedInURL == "" {
		return
	}
	for i := range a.companies {
		if a.companies[i].LinkedInURL == org.LinkedInURL {
			mergeCompany(&a.companies[i], org)
			return
		}
	}
	a.companies = append(a.companies, org)
}

func mergeCompany(dst *c.Company, src c.Company) {
	dst.Name = cmp.Or(dst.Name, src.Name)
	dst.Description = cmp.Or(dst.Description, src.Description)
	dst.Evidence = append(dst.Evidence, src.Evidence...)
}

func references(ctx context.Context, in c.Input, env c.Env, kind, query, exactURL string, r *c.EngineResult) results {
	var a results
	path := map[string]string{"people": "in", "companies": "company", "posts": "posts"}[kind]
	q := "site:linkedin.com/" + path
	if exactURL != "" {
		q += "/" + query
	} else {
		q += " " + query
		for _, k := range []string{"title", "company", "location", "school"} {
			if s := in.String(k); s != "" {
				q += " " + s
			}
		}
	}
	var searchRep c.SearchReport
	var wikiErr, indexErr error
	var wg sync.WaitGroup
	engines, useIndex := IndexSources(in, env)
	useWiki := kind != "posts" && in.UseSource(Wikidata)
	if useIndex {
		wg.Go(func() {
			searchRep, indexErr = env.Search.SearchDetailed(ctx, c.SearchQuery{Query: q, Limit: max(10, in.Limit), Engines: engines})
		})
	}
	if useWiki {
		// Wikidata searches entity labels. Apply company and title to the
		// retrieved claims and description, never to the name query.
		wg.Go(func() {
			people, orgs, err := Wiki(ctx, env.Net, query, kind == "companies", exactURL != "")
			wikiErr = err
			for _, p := range people {
				if employer := in.String("company"); employer != "" && !strings.Contains(strings.ToLower(p.Company+" "+p.Headline), strings.ToLower(employer)) {
					continue
				}
				if title := in.String("title"); title != "" && !strings.Contains(strings.ToLower(p.Headline), strings.ToLower(title)) {
					continue
				}
				a.addPerson(p)
			}
			for _, org := range orgs {
				a.addCompany(org)
			}
		})
	}
	wg.Wait()
	searchRep.Record(r)
	if useWiki {
		recordWiki(r, len(a.people)+len(a.companies), wikiErr)
	}
	if indexErr != nil && len(searchRep.Warnings) == 0 {
		r.Warn(indexErr.Error(), true)
	}
	if (!useWiki || wikiErr != nil) && (!useIndex || indexErr != nil) {
		a.failure = cmp.Or(wikiErr, indexErr)
		if indexErr != nil && c.ErrorFrom(indexErr).ExitCode == c.ExitUpstreamRefused {
			a.failure = indexErr
		}
	}
	seen := map[string]bool{}
	for _, h := range searchRep.Hits {
		if linkedURL(h.URL) == nil {
			continue
		}
		u := canonical(h.URL, path)
		if u == "" || seen[u] || exactURL != "" && exactURL != u {
			continue
		}
		seen[u] = true
		src := "index." + cmp.Or(h.Engine, "search")
		switch kind {
		case "people":
			a.addPerson(PersonFromHit(h))
		case "companies":
			name, _, _ := splitTitle(h.Title)
			org := c.Company{Name: name, LinkedInURL: u, Description: h.Snippet, Confidence: .55}
			org.Evidence = Evidence(org, src, h.URL, c.MethodIndexSnippet)
			a.addCompany(org)
		case "posts":
			post := c.SocialPost{Platform: "linkedin", Title: h.Title, Text: h.Snippet, URL: u, PublishedAt: h.Published}
			post.Evidence = Evidence(post, src, h.URL, c.MethodIndexSnippet)
			a.posts = append(a.posts, post)
		}
	}
	return a
}

func recordWiki(r *c.EngineResult, n int, err error) {
	status := c.NewSourceStatus(Wikidata.ID, n, err)
	if err != nil {
		r.Warn(status.ID+": "+status.Reason, true)
	}
	r.Source(status)
}

func search(ctx context.Context, in c.Input, env c.Env, r *c.EngineResult) {
	kind := cmp.Or(in.String("kind"), "people")
	if _, ok := IndexSources(in, env); !ok && (kind == "posts" || !in.UseSource(Wikidata)) {
		r.Fail(c.UsageError("no eligible LinkedIn search sources"))
		return
	}
	a := references(ctx, in, env, kind, in.String("query"), "", r)
	for _, p := range a.people[:min(len(a.people), in.Limit)] {
		r.Add(p)
	}
	for _, org := range a.companies[:min(len(a.companies), in.Limit)] {
		r.Add(org)
	}
	for _, post := range a.posts[:min(len(a.posts), in.Limit)] {
		r.Add(post)
	}
	if r.Count == 0 && a.failure != nil {
		r.Fail(a.failure)
	}
}

// Resolve before the LinkedIn request: a domain may not match the slug.
// Prefer an explicit link on the site over a similarly named organization.
func resolve(ctx context.Context, in c.Input, env c.Env, target string, r *c.EngineResult) (string, c.Company) {
	if link := canonical(target, "company"); link != "" {
		return link, c.Company{}
	}
	domain := companyDomain(target)
	var link, method string
	var orgs []c.Company
	var wg sync.WaitGroup
	var siteErr, wikiErr error
	site := "https://" + domain + "/"
	if domain != "" {
		wg.Go(func() {
			doc, err := fetch(ctx, env.Net, "directed", site)
			siteErr = err
			if err == nil {
				link, method = homepageSlug(doc, site)
			}
		})
	}
	if in.UseSource(Wikidata) {
		wg.Go(func() {
			q := target
			if domain != "" {
				q, _, _ = strings.Cut(strings.TrimPrefix(domain, "www."), ".")
			}
			_, orgs, wikiErr = Wiki(ctx, env.Net, q, true, false)
		})
	}
	wg.Wait()
	r.WarnErrors(siteErr)
	if in.UseSource(Wikidata) {
		recordWiki(r, len(orgs), wikiErr)
	}
	for _, org := range orgs {
		matchedDomain := domain != "" && org.Domain == strings.TrimPrefix(domain, "www.")
		matchedName := domain == "" && strings.EqualFold(org.Name, target)
		if link == org.LinkedInURL && link != "" || link == "" && (matchedDomain || matchedName) {
			return org.LinkedInURL, org
		}
	}
	if link != "" {
		org := c.Company{LinkedInURL: link, URL: site, Domain: strings.TrimPrefix(domain, "www."), Confidence: .65}
		org.Evidence = Evidence(org, "directed", site, method)
		return link, org
	}
	return "", c.Company{}
}

// Return the direct lookup error even if indirect sources supply a result:
// a successful fallback must not hide a refusal from the next lookup.
func lookupOne(ctx context.Context, in c.Input, env c.Env, kind, target string, r *c.EngineResult) error {
	if err := ctx.Err(); err != nil {
		r.Warn(err.Error(), true)
		return err
	}
	src, path, group := Profile, "in", "people"
	u := canonical(target, path)
	var resolved c.Company
	if kind == "company" {
		src, path, group = company, "company", "companies"
		u, resolved = resolve(ctx, in, env, target, r)
	}
	var err error
	if u != "" && in.UseSource(src) {
		doc, e := fetch(ctx, env.Net, src.ID, u)
		err = e
		if err == nil {
			if kind == "profile" {
				p := parseProfile(doc, u)
				if p.Name != "" {
					r.Add(p)
					return nil
				}
			} else {
				org := parseCompany(doc, u)
				if org.Name != "" {
					if resolved.LinkedInURL == org.LinkedInURL {
						org.URL = cmp.Or(org.URL, resolved.URL)
						org.Domain = cmp.Or(org.Domain, resolved.Domain)
						org.WikidataID = resolved.WikidataID
						org.Evidence = append(org.Evidence, resolved.Evidence...)
					}
					r.Add(org)
					return nil
				}
			}
			err = c.NotFoundError("no public profile fields found")
		}
	} else {
		err = c.NotFoundError("no direct LinkedIn page resolved or selected")
	}
	r.Warn(err.Error(), true)
	if ctx.Err() == nil && !in.Bool("no-fallback", false) && c.ErrorFrom(err).ExitCode != c.ExitPolicy {
		query := target
		if u != "" {
			query = strings.TrimPrefix(u, origin+"/"+path+"/")
		}
		a := references(ctx, in, env, group, query, u, r)
		if len(a.people) > 0 {
			r.Add(a.people[0])
		} else if resolved.LinkedInURL != "" {
			if len(a.companies) > 0 {
				mergeCompany(&resolved, a.companies[0])
			}
			r.Add(resolved)
		} else if len(a.companies) > 0 && (u != "" || strings.EqualFold(a.companies[0].Name, target)) {
			r.Add(a.companies[0])
		}
	}
	return err
}

func lookup(ctx context.Context, in c.Input, env c.Env, kind string, r *c.EngineResult) {
	// Do not queue another LinkedIn request until we know the previous
	// target wasn't refused. Resolution and fallback still fan out per target.
	targets := in.List("target")
	var failed error
	for i, target := range targets {
		err := lookupOne(ctx, in, env, kind, target, r)
		if err == nil {
			continue
		}
		failed = err
		code := c.ErrorFrom(err).ExitCode
		if code == c.ExitUpstreamRefused || code == c.ExitPolicy || ctx.Err() != nil {
			if i+1 < len(targets) {
				r.Warn("LinkedIn lookup stopped; remaining targets skipped", true)
			}
			break
		}
	}
	if r.Count == 0 {
		r.Fail(failed)
	}
}
