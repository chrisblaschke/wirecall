package linkedin

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
)

type wikiEntity struct {
	Labels       map[string]struct{ Value string }
	Descriptions map[string]struct{ Value string }
	Claims       map[string][]struct {
		Rank       string
		MainSnak   struct{ DataValue struct{ Value any } }
		Qualifiers map[string][]any
	}
}

func (v wikiEntity) claim(key string) string {
	for _, claim := range v.Claims[key] {
		if claim.Rank == "deprecated" || key == "P108" && len(claim.Qualifiers["P582"]) > 0 {
			continue
		}
		x := claim.MainSnak.DataValue.Value
		if m, ok := x.(object); ok {
			return value(m["id"])
		}
		if s := value(x); s != "" {
			return s
		}
	}
	return ""
}

func wikiGet(ctx context.Context, net c.Net, q url.Values, dst any) error {
	q.Set("format", "json")
	res, err := net.Fetch(ctx, c.HTTPRequest{Source: Wikidata.ID, URL: wiki + "/w/api.php?" + q.Encode()})
	if err != nil {
		return err
	}
	switch res.Status {
	case 429:
		return &c.NetError{Kind: c.ErrRateLimited, Status: res.Status, Msg: "Wikidata rate limit"}
	case 403, 202:
		return &c.NetError{Kind: c.ErrChallenge, Status: res.Status, Msg: "Wikidata challenge"}
	}
	if res.Status != 200 {
		return fmt.Errorf("Wikidata HTTP %d", res.Status)
	}
	var status struct{ Error *struct{ Code string } }
	if err = json.Unmarshal(res.Body, &status); err != nil {
		return err
	}
	if status.Error != nil {
		if status.Error.Code == "ratelimited" {
			return &c.NetError{Kind: c.ErrRateLimited, Msg: "Wikidata rate limit"}
		}
		return fmt.Errorf("Wikidata: %s", status.Error.Code)
	}
	return json.Unmarshal(res.Body, dst)
}

func entities(ctx context.Context, net c.Net, ids []string) (map[string]wikiEntity, error) {
	var data struct{ Entities map[string]wikiEntity }
	if len(ids) == 0 {
		return nil, nil
	}
	err := wikiGet(ctx, net, url.Values{"action": {"wbgetentities"}, "ids": {strings.Join(ids, "|")}, "props": {"labels|descriptions|claims"}, "languages": {"en"}}, &data)
	return data.Entities, err
}

// Wiki looks up a name or, with exact=true, an external LinkedIn identifier.
// The search endpoint finds IDs only. Trust the claims, not name similarity.
func Wiki(ctx context.Context, net c.Net, query string, companies, exact bool) ([]c.Person, []c.Company, error) {
	var ids []string
	if exact {
		prop := "P6634"
		if companies {
			prop = "P4264"
		}
		var data struct {
			Query struct{ Search []struct{ Title string } }
		}
		err := wikiGet(ctx, net, url.Values{"action": {"query"}, "list": {"search"}, "srsearch": {"haswbstatement:" + prop + "=" + query}, "srnamespace": {"0"}}, &data)
		if err != nil {
			return nil, nil, err
		}
		for _, hit := range data.Query.Search {
			ids = append(ids, hit.Title)
		}
	} else {
		var data struct{ Search []struct{ ID string } }
		err := wikiGet(ctx, net, url.Values{"action": {"wbsearchentities"}, "language": {"en"}, "search": {query}, "limit": {"10"}}, &data)
		if err != nil {
			return nil, nil, err
		}
		for _, hit := range data.Search {
			ids = append(ids, hit.ID)
		}
	}
	ids = ids[:min(len(ids), 20)]
	data, err := entities(ctx, net, ids)
	if err != nil {
		return nil, nil, err
	}
	var employers []string
	for _, id := range ids {
		if employer := data[id].claim("P108"); !companies && employer != "" && !slices.Contains(employers, employer) {
			employers = append(employers, employer)
		}
	}
	labels, err := entities(ctx, net, employers)
	var people []c.Person
	var orgs []c.Company
	for _, id := range ids {
		v := data[id]
		name := v.Labels["en"].Value
		desc := v.Descriptions["en"].Value
		site := v.claim("P856")
		u := wiki + "/wiki/" + id
		if companies {
			slug := v.claim("P4264")
			if slug == "" || exact && !strings.EqualFold(slug, query) {
				continue
			}
			org := c.Company{
				Name:        name,
				Description: desc,
				LinkedInURL: canonical(slug, "company"),
				URL:         site,
				Domain:      siteDomain(site),
				WikidataID:  id,
				Confidence:  .85,
			}
			org.Evidence = Evidence(org, Wikidata.ID, u, c.MethodAPI)
			orgs = append(orgs, org)
		} else {
			slug := v.claim("P6634")
			if exact && !strings.EqualFold(slug, query) || slug == "" && v.claim("P31") != "Q5" {
				continue
			}
			employer := v.claim("P108")
			p := c.Person{
				Name:        name,
				Headline:    desc,
				LinkedInURL: canonical(slug, "in"),
				Website:     site,
				Company:     labels[employer].Labels["en"].Value,
				Profiles:    map[string]string{"wikidata": u},
				Confidence:  .85,
			}
			for _, claim := range []struct{ property, platform, host string }{{"P496", "orcid", "orcid.org"}, {"P2037", "github", "github.com"}} {
				if handle := v.claim(claim.property); handle != "" {
					p.Profiles[claim.platform] = "https://" + claim.host + "/" + handle
				}
			}
			p.Evidence = Evidence(p, Wikidata.ID, u, c.MethodAPI)
			people = append(people, p)
		}
	}
	return people, orgs, err
}

func PersonFromHit(h c.SearchHit) c.Person {
	if linkedURL(h.URL) == nil {
		return c.Person{}
	}
	link := canonical(h.URL, "in")
	if link == "" {
		return c.Person{}
	}
	name, title, company := splitTitle(h.Title)
	p := c.Person{Name: name, Title: title, Company: company, About: h.Snippet, LinkedInURL: link, Confidence: .55}
	p.Evidence = Evidence(p, "index."+cmp.Or(h.Engine, "search"), h.URL, c.MethodIndexSnippet)
	return p
}
