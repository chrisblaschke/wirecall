// Package linkedin reads public LinkedIn pages, the guest job API and
// independently published profile references. It never signs in.
package linkedin

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

const origin = "https://www.linkedin.com"
const wiki = "https://www.wikidata.org"

var Wikidata = c.SourceSpec{ID: "wikidata", Origins: []string{wiki}, Sends: []string{"name or LinkedIn slug and matching entity IDs"}, Default: true}
var Profile = c.SourceSpec{ID: "linkedin.profile", Origins: []string{origin}, Sends: []string{"public LinkedIn profile slug"}, Default: true}
var company = c.SourceSpec{ID: "linkedin.company", Origins: []string{origin}, Sends: []string{"public company slug"}, Default: true}
var jobs = c.SourceSpec{ID: "linkedin.jobs", Origins: []string{origin}, Sends: []string{"keywords, filters or posting ID"}, Default: true}

type Engine struct {
	Kind  string
	Index []c.SourceSpec
}

func flag(name, help string) c.ArgSpec   { return c.ArgSpec{Name: name, Help: help, Kind: c.ArgString} }
func toggle(name, help string) c.ArgSpec { return c.ArgSpec{Name: name, Help: help, Kind: c.ArgBool} }
func (e Engine) Spec() c.EngineSpec {
	s := c.EngineSpec{Path: []string{"linkedin", e.Kind}, MaxRequests: 60}
	arg := c.ArgSpec{Name: "target", Kind: c.ArgString, Required: true, Positional: true}
	example := ""
	switch e.Kind {
	case "profile", "company":
		arg.Kind, arg.Variadic, arg.Help = c.ArgList, true, "LinkedIn slug or URL"
		s.ItemType, s.Summary, example = c.ItemPerson, "Read public LinkedIn profiles with field-level evidence.", "satyanadella"
		s.Sources = append([]c.SourceSpec{Profile, Wikidata}, e.Index...)
		if e.Kind == "company" {
			arg.Target, arg.Help = c.TargetURL, "Company slug, LinkedIn URL, domain or name"
			s.Directed = c.DirectedSpec{Scope: c.ScopeSameSite, MaxPages: 20}
			s.ItemType, s.Summary, example = c.ItemCompany, "Read public company profiles and resolve company domains.", "microsoft"
			s.Sources[0] = company
		}
		s.Args = []c.ArgSpec{arg, toggle("no-fallback", "Do not use indirect sources after a refusal")}
	case "job":
		arg.Help = "Job ID or LinkedIn job URL"
		s.ItemType, s.Summary, example = c.ItemJob, "Read one public job posting.", "1234567890"
		s.Sources = []c.SourceSpec{jobs}
		s.Args = []c.ArgSpec{arg}
	case "jobs", "search":
		arg.Name, arg.Help = "keywords", "Job search keywords"
		s.ItemType, s.Summary, example = c.ItemJob, "Search public job postings.", "engineer"
		s.DefaultLimit, s.MaxLimit, s.MaxRequests = 25, 250, 280
		s.Sources = []c.SourceSpec{jobs}
		if e.Kind == "search" {
			arg.Name, arg.Help = "query", "Search terms"
			s.ItemType, s.Summary, example = c.ItemPerson, "Find public LinkedIn profiles, companies, posts or jobs.", "engineer"
			s.DefaultLimit, s.MaxLimit = 10, 50
			s.Sources = append([]c.SourceSpec{jobs, Wikidata}, e.Index...)
			s.Args = []c.ArgSpec{
				{Name: "kind", Kind: c.ArgEnum, Default: "people", Enum: []string{"people", "companies", "jobs", "posts"}, Help: "Record type"},
				flag("title", "Title filter"),
				flag("school", "School filter"),
			}
		}
		s.Args = append([]c.ArgSpec{arg}, s.Args...)
		s.Args = append(s.Args,
			flag("company", "Company name or LinkedIn ID"),
			flag("location", "Location"),
			toggle("remote", "Remote jobs"),
			toggle("hybrid", "Hybrid jobs"),
			toggle("onsite", "On-site jobs"),
			c.ArgSpec{Name: "posted", Kind: c.ArgEnum, Enum: []string{"24h", "week", "month"}, Help: "Posting age"},
			flag("level", "Internship, entry, associate, mid-senior, director or executive"),
			flag("type", "Full-time, part-time, contract, temporary, internship or volunteer"),
			toggle("hydrate", "Read job descriptions"),
		)
	}
	var sample any = example
	if arg.Variadic {
		sample = []string{example}
	}
	s.Examples = []c.Example{{Title: s.Summary, CLI: "wirecall " + s.Name() + " " + example, Args: map[string]any{arg.Name: sample}}}
	s.MCP = &c.MCPSpec{Tool: "linkedin_" + e.Kind, Title: s.Name(), Description: s.Summary, ReadOnly: true, OpenWorld: true}
	return s
}

func (e Engine) Plan(in c.Input) (c.EnginePlan, error) {
	s := e.Spec()
	p := c.EnginePlan{Command: s.Name(), MaxRequests: s.MaxRequests}
	jobMode := e.Kind == "jobs" || e.Kind == "job" || in.String("kind") == "jobs"
	if e.Kind == "jobs" || e.Kind == "search" {
		if strings.TrimSpace(in.String(s.Args[0].Name)) == "" {
			return p, c.UsageError("search terms required")
		}
		if jobMode {
			if _, err := jobParams(in); err != nil {
				return p, err
			}
		}
	} else if len(in.List("target")) == 0 {
		return p, c.UsageError("target required")
	}
	needsResolution := false
	for _, target := range in.List("target") {
		switch e.Kind {
		case "profile":
			if canonical(target, "in") == "" {
				return p, c.UsageError("invalid LinkedIn profile slug or URL")
			}
		case "job":
			if jobID(target) == "" {
				return p, c.UsageError("invalid job ID or URL")
			}
		case "company":
			if d := companyDomain(target); d != "" {
				needsResolution = true
				p.Targets = append(p.Targets, c.PlannedAction{
					Kind:   c.EventHTTP,
					Class:  c.ClassDirected,
					Source: "directed",
					Method: "GET",
					Target: "https://" + d + "/",
					Sends:  []string{"homepage request to resolve LinkedIn URL"},
				})
			} else if canonical(target, "company") == "" {
				if strings.ContainsAny(target, "/:?#@") || strings.TrimSpace(target) == "" {
					return p, c.UsageError("invalid company slug, URL or name")
				}
				needsResolution = true
			}
		}
	}
	localPlanned := false
	for _, src := range s.Sources {
		if !in.UseSource(src) || src.ID == jobs.ID && !jobMode || jobMode && src.ID != jobs.ID {
			continue
		}
		if (src.Index || src.ID == Wikidata.ID) && in.Bool("no-fallback", false) && !(needsResolution && src.ID == Wikidata.ID) {
			continue
		}
		if in.String("kind") == "posts" && src.ID == Wikidata.ID {
			continue
		}
		if src.Index && !localPlanned {
			p.Targets = append(p.Targets, c.PlannedAction{
				Kind:   c.EventHTTP,
				Class:  c.ClassLocal,
				Source: "local",
				Method: "GET or POST",
				Target: "<WIRECALL_SEARCH_URL, if configured>",
				Sends:  src.Sends,
				Note:   "CLI only; replaces public indexes when configured",
			})
			localPlanned = true
		}
		for _, o := range src.Origins {
			p.Targets = append(p.Targets, c.PlannedAction{Kind: c.EventHTTP, Class: c.ClassFixed, Source: src.ID, Method: "GET", Target: o, Sends: src.Sends})
		}
	}
	if e.Kind == "search" && len(p.Targets) == 0 && (len(e.Index) > 0 || in.NoIndex || jobMode) {
		return p, c.UsageError("no eligible LinkedIn search sources")
	}
	return p, nil
}

func (e Engine) Run(ctx context.Context, in c.Input, env c.Env) c.EngineResult {
	s := e.Spec()
	r := c.NewResult(s.Name())
	if _, err := e.Plan(in); err != nil {
		r.Fail(err)
		return r
	}
	if in.Limit <= 0 {
		in.Limit = s.DefaultLimit
	}
	in.Limit = min(in.Limit, s.MaxLimit)
	switch {
	case e.Kind == "profile" || e.Kind == "company":
		lookup(ctx, in, env, e.Kind, &r)
	case e.Kind == "search" && in.String("kind") != "jobs":
		search(ctx, in, env, &r)
	case !in.UseSource(jobs):
		r.Fail(c.UsageError("job searches require linkedin.jobs"))
	case e.Kind == "job":
		j, err := detail(ctx, env.Net, jobID(in.String("target")))
		if err != nil {
			r.Fail(err)
		} else {
			r.Add(j)
		}
	default:
		listJobs(ctx, in, env.Net, &r)
	}
	return r
}

var slug = regexp.MustCompile(`^[\pL\pN_\-]+$`)

func linkedURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Port() != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil
	}
	h := strings.ToLower(u.Host)
	if h != "linkedin.com" && !strings.HasSuffix(h, ".linkedin.com") {
		return nil
	}
	return u
}

func canonical(raw, kind string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "linkedin.com/") || strings.HasPrefix(raw, "www.linkedin.com/") {
		raw = "https://" + raw
	}
	if u := linkedURL(raw); u != nil {
		if !strings.HasPrefix(u.Path, "/"+kind+"/") {
			return ""
		}
		raw = strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"+kind+"/"), "/")
	} else {
		raw = strings.TrimPrefix(strings.Trim(raw, "/"), kind+"/")
	}
	if !slug.MatchString(raw) || len(raw) > 256 {
		return ""
	}
	return origin + "/" + kind + "/" + url.PathEscape(strings.ToLower(raw))
}
func companyDomain(input string) string {
	d := strings.ToLower(strings.TrimSpace(input))
	if strings.Contains(d, "*") || !c.ValidFixedOrigin("https://"+d) {
		return ""
	}
	return d
}

func fetch(ctx context.Context, net c.Net, src, u string) (*htmlx.Node, error) {
	res, err := net.Fetch(ctx, c.HTTPRequest{Source: src, URL: u, UA: c.UABrowser})
	if err != nil {
		return nil, err
	}
	switch res.Status {
	case 429, 999:
		return nil, &c.NetError{Kind: c.ErrRateLimited, Status: res.Status, Msg: fmt.Sprintf("%s HTTP %d", src, res.Status)}
	case 401, 403:
		return nil, &c.NetError{Kind: c.ErrWalled, Status: res.Status, Msg: src + " sign-in required"}
	case 404:
		return nil, c.NotFoundError("public page not found")
	}
	if res.Status/100 != 2 {
		return nil, fmt.Errorf("%s HTTP %d", src, res.Status)
	}
	doc := htmlx.Parse(res.Body, "")
	if src == "directed" {
		return doc, nil
	}
	title := strings.ToLower(doc.First("title").Text())
	// Public profiles can include an optional login modal. A login-only
	// page or a redirect to an authwall is not a public profile.
	final, _ := url.Parse(res.FinalURL)
	path := ""
	if final != nil {
		path = final.Path
	}
	wall := strings.HasPrefix(path, "/authwall") || strings.HasPrefix(path, "/login") || strings.HasPrefix(path, "/uas/login")
	if wall || strings.Contains(title, "sign in") || strings.Contains(title, "linkedin login") || doc.First(".authwall, #authwall, body.authwall-page") != nil || doc.First("form.login__form") != nil && doc.First("script[type='application/ld+json'],meta[property='og:title']") == nil {
		return nil, &c.NetError{Kind: c.ErrWalled, Status: res.Status, Msg: "LinkedIn sign-in wall"}
	}
	if strings.Contains(res.FinalURL, "/checkpoint/") || doc.First("#captcha-challenge, #captcha-internal, form[action*=captcha]") != nil {
		return nil, &c.NetError{Kind: c.ErrChallenge, Status: res.Status, Msg: "LinkedIn challenge"}
	}
	return doc, nil
}

func attr(n *htmlx.Node, key string) string { v, _ := n.Attr(key); return strings.TrimSpace(v) }
