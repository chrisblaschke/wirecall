package linkedin

import (
	"cmp"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

type object = map[string]any

func value(x any) string {
	switch v := x.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case object:
		return cmp.Or(value(v["name"]), value(v["url"]), value(v["value"]))
	case []any:
		if len(v) > 0 {
			return value(v[0])
		}
	}
	return ""
}
func values(x any) []string {
	var out []string
	for _, item := range htmlx.LDValues(x) {
		if s := value(item); s != "" {
			out = append(out, s)
		}
	}
	return out
}
func address(x any) string {
	v, ok := x.(object)
	if !ok {
		return value(x)
	}
	var parts []string
	for _, field := range []string{"addressLocality", "addressRegion", "addressCountry"} {
		if s := value(v[field]); s != "" {
			parts = append(parts, s)
		}
	}
	return cmp.Or(strings.Join(parts, ", "), value(v))
}
func imageURL(g htmlx.LDGraph, x any) string {
	v := g.ResolveRef(x)
	if img, ok := v.(object); ok {
		return cmp.Or(value(img["url"]), value(img["contentUrl"]))
	}
	return value(v)
}

var followerRE = regexp.MustCompile(`(?i)([0-9][0-9,]*)\s+followers\b`)
var connectionRE = regexp.MustCompile(`(?i)([0-9][0-9,]*\+?)\s+connections\b`)

func capture(r *regexp.Regexp, s string) string {
	if m := r.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}
func followers(s string) int {
	n, _ := strconv.Atoi(strings.ReplaceAll(capture(followerRE, s), ",", ""))
	return n
}
func date(s string) string {
	for _, layout := range []string{"2006-01-02", "2006-01", "Jan 2006", "January 2006", time.RFC3339} {
		if d, err := time.Parse(layout, s); err == nil {
			return d.Format("2006-01")
		}
	}
	if _, err := time.Parse("2006", s); err == nil {
		return s
	}
	return ""
}
func dates(n *htmlx.Node) (string, string) {
	var d [2]string
	for i, t := range n.Find("time") {
		if i == 2 {
			break
		}
		d[i] = date(cmp.Or(attr(t, "datetime"), t.Text()))
	}
	return d[0], d[1]
}
func splitTitle(title string) (name, role, employer string) {
	title, _, _ = strings.Cut(title, " | LinkedIn")
	title = strings.ReplaceAll(title, " – ", " - ")
	name, rest, _ := strings.Cut(title, " - ")
	role, employer, _ = strings.Cut(rest, " - ")
	if employer == "" {
		role, employer, _ = strings.Cut(role, " at ")
	}
	return strings.TrimSpace(name), strings.TrimSpace(role), strings.TrimSpace(employer)
}

// PersonFromLD is shared with the public team-page reader.
func PersonFromLD(g htmlx.LDGraph, v object, src, u string) c.Person {
	p := c.Person{
		Name:       value(v["name"]),
		FirstName:  value(v["givenName"]),
		LastName:   value(v["familyName"]),
		Title:      value(v["jobTitle"]),
		Headline:   value(v["headline"]),
		About:      value(v["description"]),
		ImageURL:   imageURL(g, v["image"]),
		Location:   address(g.ResolveRef(v["address"])),
		SameAs:     values(v["sameAs"]),
		Skills:     values(v["knowsAbout"]),
		Languages:  values(v["knowsLanguage"]),
		Confidence: .9,
	}
	if p.Name == "" {
		p.Name = strings.TrimSpace(p.FirstName + " " + p.LastName)
	}
	for _, link := range append([]string{value(v["url"]), value(v["@id"])}, p.SameAs...) {
		if linkedURL(link) != nil {
			if s := canonical(link, "in"); s != "" {
				p.LinkedInURL = s
				break
			}
		}
	}
	for _, raw := range p.SameAs {
		site, err := url.Parse(raw)
		if err == nil && site.Scheme == "https" && site.User == nil && strings.EqualFold(site.Host, "github.com") && slug.MatchString(strings.Trim(site.Path, "/")) {
			p.Profiles = map[string]string{"github": raw}
			break
		}
	}
	if site := value(v["url"]); linkedURL(site) == nil && strings.HasPrefix(site, "https://") {
		p.Website = site
	}
	for _, mail := range values(v["email"]) {
		p.Emails = append(p.Emails, strings.TrimPrefix(mail, "mailto:"))
	}
	for _, x := range htmlx.LDValues(v["worksFor"]) {
		role, _ := g.ResolveRef(x).(object)
		org := role
		if nested, ok := g.ResolveRef(role["worksFor"]).(object); ok {
			org = nested
		}
		item := c.ExperienceItem{
			Company:    value(org["name"]),
			CompanyURL: value(org["url"]),
			Title:      cmp.Or(value(role["roleName"]), value(role["jobTitle"])),
			Start:      date(value(role["startDate"])),
			End:        date(value(role["endDate"])),
		}
		if item.Company == "" {
			item.Company = value(cmp.Or(role["worksFor"], x))
		}
		if item.Company == "" {
			continue
		}
		if p.Company == "" && item.End == "" {
			p.Company = item.Company
			if p.Title == "" {
				p.Title = item.Title
			}
		}
		p.Experience = append(p.Experience, item)
	}
	for _, x := range htmlx.LDValues(v["alumniOf"]) {
		x = g.ResolveRef(x)
		a, _ := x.(object)
		school := cmp.Or(value(g.ResolveRef(a["alumniOf"])), value(x))
		if school != "" {
			p.Education = append(p.Education, c.EducationItem{School: school, Start: date(value(a["startDate"])), End: date(value(a["endDate"]))})
		}
	}
	p.Evidence = Evidence(p, src, u, c.MethodJSONLD)
	return p
}

// HTML often includes additional roles or degrees. Match by organization,
// not list position, and prefer structured dates when available.
func history(doc *htmlx.Node, p *c.Person, u string) {
	add := func(prefix string, x any) {
		for _, ev := range Evidence(x, Profile.ID, u, c.MethodHTML) {
			ev.Field = prefix + "." + ev.Field
			p.Evidence = append(p.Evidence, ev)
		}
	}
	for _, li := range doc.Find(".experience-item, .experience__list > li, #experience li, .experience > ul > li") {
		start, end := dates(li)
		x := c.ExperienceItem{
			Title:       li.First(".experience-item__title,.profile-section-card__title,h3").Text(),
			Company:     li.First(".experience-item__subtitle,.profile-section-card__subtitle,h4").Text(),
			CompanyURL:  attr(li.First("a[href*=/company/]"), "href"),
			Location:    li.First(".experience-item__location,.location").Text(),
			Description: li.First(".experience-item__description,.profile-section-card__description").Text(),
			Start:       start,
			End:         end,
		}
		if x.Title == "" && x.Company == "" {
			continue
		}
		i := slices.IndexFunc(p.Experience, func(y c.ExperienceItem) bool {
			return x.Company != "" && strings.EqualFold(x.Company, y.Company) && (y.Title == "" || y.Title == x.Title)
		})
		if i < 0 {
			i = len(p.Experience)
			p.Experience = append(p.Experience, x)
		} else {
			y := p.Experience[i]
			y.Start = cmp.Or(y.Start, x.Start)
			y.End = cmp.Or(y.End, x.End)
			y.Title = cmp.Or(y.Title, x.Title)
			y.CompanyURL = cmp.Or(y.CompanyURL, x.CompanyURL)
			y.Location = cmp.Or(y.Location, x.Location)
			y.Description = cmp.Or(y.Description, x.Description)
			p.Experience[i] = y
		}
		add(fmt.Sprintf("experience[%d]", i), x)
	}
	for _, li := range doc.Find(".education-item,.education__list > li,#education li,.education > ul > li") {
		start, end := dates(li)
		x := c.EducationItem{
			School: li.First(".education-item__school-name,.profile-section-card__title,h3").Text(),
			Degree: li.First(".education-item__degree-info,.education-item__degree-name,.degree,h4").Text(),
			Field:  li.First(".education-item__field-of-study").Text(),
			Start:  start,
			End:    end,
		}
		if x.School == "" {
			continue
		}
		i := slices.IndexFunc(p.Education, func(y c.EducationItem) bool { return strings.EqualFold(y.School, x.School) && y.Degree == "" })
		if i < 0 {
			i = len(p.Education)
			p.Education = append(p.Education, x)
		} else {
			y := &p.Education[i]
			y.Degree = x.Degree
			y.Field = x.Field
			y.Start = cmp.Or(y.Start, x.Start)
			y.End = cmp.Or(y.End, x.End)
		}
		add(fmt.Sprintf("education[%d]", i), x)
	}
}

func parseProfile(doc *htmlx.Node, u string) c.Person {
	graph := htmlx.Entities(doc)
	meta := htmlx.ExtractMeta(doc, u)
	name, title, employer := splitTitle(cmp.Or(meta.OpenGraph["title"], meta.Title))
	heading := cmp.Or(doc.First(".top-card-layout__title,h1").Text(), name)
	p := PersonFromLD(graph, graph.Select(u, heading, "Person"), Profile.ID, u)
	text := meta.Description + " " + doc.Text()
	h := c.Person{
		Name:        heading,
		Headline:    doc.First(".top-card-layout__headline,.top-card-layout__first-subline,.headline").Text(),
		Title:       title,
		Company:     employer,
		Location:    doc.First(".top-card__subline-item,.top-card-layout__second-subline .top-card__subline-item,.location").Text(),
		ImageURL:    meta.Image,
		Followers:   followers(text),
		Connections: capture(connectionRE, text),
		About:       cmp.Or(doc.First(".summary__text,.core-section-container__content .summary,#about p").Text(), meta.Description),
		LinkedInURL: cmp.Or(canonical(meta.Canonical, "in"), canonical(meta.OpenGraph["url"], "in"), u),
	}
	h.Evidence = Evidence(h, Profile.ID, u, c.MethodHTML)
	if p.Name == "" {
		p.Confidence = .75
	}
	MergePerson(&p, h)
	history(doc, &p, u)
	if len(p.Experience) > 0 && p.Experience[0].End == "" {
		current := p.Experience[0]
		fields := c.Person{}
		if p.Title == "" {
			fields.Title = current.Title
		}
		if p.Company == "" {
			fields.Company = current.Company
		}
		fields.Evidence = Evidence(fields, Profile.ID, u, c.MethodHTML)
		MergePerson(&p, fields)
	}
	return p
}

func siteDomain(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}
