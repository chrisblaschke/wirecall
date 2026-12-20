package linkedin

import (
	"cmp"
	"slices"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

func organization(g htmlx.LDGraph, target, heading string) object {
	return g.Select(target, heading, "Organization", "Corporation", "LocalBusiness", "EducationalOrganization")
}

func homepageSlug(doc *htmlx.Node, target string) (string, string) {
	v := organization(htmlx.Entities(doc), target, doc.First("h1").Text())
	for _, link := range values(v["sameAs"]) {
		if linkedURL(link) != nil {
			if u := canonical(link, "company"); u != "" {
				return u, c.MethodJSONLD
			}
		}
	}
	for _, a := range doc.Find("a[href]") {
		link := attr(a, "href")
		if linkedURL(link) != nil {
			if u := canonical(link, "company"); u != "" {
				return u, c.MethodHTML
			}
		}
	}
	return "", ""
}

func parseCompany(doc *htmlx.Node, u string) c.Company {
	g := htmlx.Entities(doc)
	meta := htmlx.ExtractMeta(doc, u)
	name, _, _ := splitTitle(cmp.Or(meta.OpenGraph["title"], meta.Title))
	heading := cmp.Or(doc.First("h1").Text(), name)
	v := organization(g, u, heading)
	org := c.Company{
		Name:         value(v["name"]),
		Description:  value(v["description"]),
		Industry:     value(v["industry"]),
		Founded:      value(v["foundingDate"]),
		Headquarters: address(g.ResolveRef(v["address"])),
		LogoURL:      imageURL(g, v["logo"]),
		Specialties:  strings.Join(values(v["knowsAbout"]), ", "),
		Size:         value(g.ResolveRef(v["numberOfEmployees"])),
		Confidence:   .9,
	}
	for _, link := range append([]string{value(v["url"]), value(v["@id"])}, values(v["sameAs"])...) {
		if linkedURL(link) != nil {
			org.LinkedInURL = cmp.Or(org.LinkedInURL, canonical(link, "company"))
		} else if siteDomain(link) != "" && link == value(v["url"]) {
			org.URL = link
		}
	}
	org.Domain = siteDomain(org.URL)
	org.Evidence = Evidence(org, company.ID, u, c.MethodJSONLD)
	fields := map[string]string{}
	for _, dt := range doc.Find("dt") {
		// Some pages put every term in one definition list.
		var dd *htmlx.Node
		siblings := dt.Parent.Children
		for _, n := range siblings[slices.Index(siblings, dt)+1:] {
			if n.Tag == "dt" {
				break
			}
			if n.Tag == "dd" {
				dd = n
				break
			}
		}
		label := strings.ToLower(strings.TrimSpace(dt.Text()))
		fields[label] = dd.Text()
		if label == "website" {
			href := attr(dd.First("a"), "href")
			if link := linkedURL(href); link != nil {
				href = link.Query().Get("url")
			}
			if siteDomain(href) != "" {
				fields[label] = href
			}
		}
	}
	// Only attribute missing fields to HTML, not JSON-LD values.
	html := c.Company{}
	fill := func(dst, observed *string, fallback string) {
		if *dst == "" {
			*dst, *observed = fallback, fallback
		}
	}
	if org.Name == "" {
		org.Confidence = .75
		html.Name, org.Name = heading, heading
	}
	if org.Description == "" {
		html.Description = cmp.Or(doc.First("[data-test-id=about-us__description],.about-us__description").Text(), meta.Description)
		org.Description = html.Description
	}
	if org.LinkedInURL == "" {
		html.LinkedInURL = cmp.Or(canonical(meta.Canonical, "company"), canonical(meta.OpenGraph["url"], "company"), u)
		org.LinkedInURL = html.LinkedInURL
	}
	if org.URL == "" {
		site := fields["website"]
		if companyDomain(site) != "" {
			site = "https://" + site
		}
		if domain := siteDomain(site); domain != "" {
			html.URL, org.URL = site, site
			html.Domain, org.Domain = domain, domain
		}
	}
	fill(&org.Industry, &html.Industry, fields["industry"])
	fill(&org.Size, &html.Size, fields["company size"])
	fill(&org.Headquarters, &html.Headquarters, fields["headquarters"])
	fill(&org.Founded, &html.Founded, fields["founded"])
	fill(&org.Specialties, &html.Specialties, fields["specialties"])
	fill(&org.LogoURL, &html.LogoURL, meta.Image)
	html.Followers = followers(meta.Description + " " + doc.Text())
	org.Followers = html.Followers
	org.Evidence = append(org.Evidence, Evidence(html, company.ID, u, c.MethodHTML)...)
	return org
}
