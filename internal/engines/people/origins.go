// Package people reconciles public professional identities. A name alone
// is not sufficient evidence to join two accounts.
package people

import (
	"cmp"
	"context"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	li "github.com/chrisblaschke/wirecall/internal/engines/linkedin"
)

const (
	github   = "https://api.github.com"
	orcid    = "https://pub.orcid.org"
	alex     = "https://api.openalex.org"
	wiki     = "https://www.wikidata.org"
	keybase  = "https://keybase.io"
	avatar   = "https://api.gravatar.com"
	linkedin = "https://www.linkedin.com"
)

func source(id, origin, sends string) c.SourceSpec {
	return c.SourceSpec{ID: id, Origins: []string{origin}, Sends: []string{sends}, Default: true}
}

var gh = source("github", github, "name and filters, public account or repository ID")
var oa = source("openalex", alex, "author name")
var oc = source("orcid", orcid, "author name")
var wd = source("wikidata", wiki, "name, public slug and matching entity IDs")
var kb = source("keybase", keybase, "public GitHub username")
var gv = source("gravatar", avatar, "SHA-256 of normalized email")
var ln = source("linkedin.profile", linkedin, "public profile slug")

type Engine struct {
	Kind  string
	Index []c.SourceSpec
}

func (e Engine) Spec() c.EngineSpec {
	s := c.EngineSpec{
		Path:        []string{"people", e.Kind},
		ItemType:    c.ItemPerson,
		MaxRequests: 48,
		Directed:    c.DirectedSpec{Scope: c.ScopeSameSite, MaxPages: 3},
		Sources:     []c.SourceSpec{gh, oa, oc, wd},
	}
	if e.Kind == "find" {
		s.Summary = "Rank people by matching public accounts, employers and independent sources."
		s.DefaultLimit, s.MaxLimit = 10, 25
		s.Args = []c.ArgSpec{
			{Name: "query", Positional: true, Kind: c.ArgString, Help: "Person's name"},
			{Name: "name", Kind: c.ArgString, Help: "Person's name"},
			{Name: "company", Kind: c.ArgString, Help: "Employer"},
			{Name: "domain", Kind: c.ArgString, Help: "Employer domain", Target: c.TargetDomain},
			{Name: "title", Kind: c.ArgString, Help: "Job title"},
			{Name: "location", Kind: c.ArgString, Help: "Location"},
		}
		s.Examples = []c.Example{{Title: "Find by name and company", CLI: `wirecall people find "Satya Nadella" --company Microsoft`, Args: map[string]any{"query": "Satya Nadella", "company": "Microsoft"}}}
	} else {
		s.Summary = "Enrich an identity from public profiles and independently corroborated links."
		s.Directed.MaxDiscovered = 3
		s.Sources = append(s.Sources, kb, gv, ln)
		s.Args = []c.ArgSpec{
			{Name: "target", Kind: c.ArgString, Positional: true, Required: true, Target: c.TargetURL, Help: "LinkedIn URL, github:user, email or website URL"},
			{Name: "deep", Kind: c.ArgBool, Help: "Follow public personal sites and linked profiles"},
		}
		s.Examples = []c.Example{{Title: "Read a public GitHub profile", CLI: "wirecall people enrich github:octocat", Args: map[string]any{"target": "github:octocat"}}}
	}
	s.Sources = append(s.Sources, e.Index...)
	s.MCP = &c.MCPSpec{Tool: "people_" + e.Kind, Title: s.Name(), Description: s.Summary, ReadOnly: true, OpenWorld: true}
	return s
}
func name(in c.Input) string { return strings.TrimSpace(cmp.Or(in.String("name"), in.String("query"))) }
func deep(in c.Input) bool   { return in.Bool("deep", false) || in.Read > 0 }

var userRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}$`)

func identify(raw string) (string, string) {
	if u, ok := strings.CutPrefix(raw, "github:"); ok && userRE.MatchString(u) {
		return "github", u
	}
	if a, err := mail.ParseAddress(raw); err == nil && a.Address == raw {
		return "email", strings.ToLower(raw)
	}
	if u, err := url.Parse(raw); err == nil && u.User == nil && u.Hostname() != "" && (u.Scheme == "https" || u.Scheme == "http") {
		host := strings.ToLower(u.Hostname())
		if host == "linkedin.com" || strings.HasSuffix(host, ".linkedin.com") {
			if p := li.PersonFromHit(c.SearchHit{URL: raw}); p.LinkedInURL != "" {
				return "linkedin", p.LinkedInURL
			}
			return "", ""
		}
		if host == "github.com" {
			if name := strings.Trim(u.Path, "/"); userRE.MatchString(name) {
				return "github", name
			}
		}
		if u.Scheme == "https" {
			return "site", raw
		}
	}
	return "", ""
}
func (e Engine) Plan(in c.Input) (c.EnginePlan, error) {
	s := e.Spec()
	p := c.EnginePlan{Command: s.Name(), MaxRequests: s.MaxRequests}
	directed := func(u string) {
		p.Targets = append(p.Targets, c.PlannedAction{
			Kind:   c.EventHTTP,
			Class:  c.ClassDirected,
			Source: "directed",
			Method: "GET",
			Target: u,
			Sends:  []string{"public page path"},
		})
	}
	kind, value := identify(in.String("target"))
	if e.Kind == "find" {
		d := strings.ToLower(in.String("domain"))
		if d == "" && name(in) == "" && in.String("company") == "" {
			return p, c.UsageError("provide a name, --company or --domain")
		}
		if d != "" {
			if !c.ValidFixedOrigin("https://"+d) || strings.Contains(d, "*") {
				return p, c.UsageError("invalid --domain")
			}
			directed("https://" + d + "/about")
			directed("https://" + d + "/team")
		}
	} else {
		if kind == "" {
			return p, c.UsageError("provide a LinkedIn URL, github:user, email or HTTPS website")
		}
		if kind == "site" {
			directed(value)
		}
		if deep(in) {
			p.Targets = append(p.Targets, c.PlannedAction{
				Kind:   c.EventHTTP,
				Method: "GET",
				Class:  c.ClassDiscovered,
				Source: "discovered",
				Target: "<public profile website>",
				Sends:  []string{"published website path"},
			})
		}
	}
	localPlanned := false
	for _, src := range s.Sources {
		if !in.UseSource(src) || src.ID == gv.ID && kind != "email" {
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
			p.Targets = append(p.Targets, c.PlannedAction{Kind: c.EventHTTP, Class: c.ClassFixed, Source: src.ID, Target: o, Method: "GET", Sends: src.Sends})
		}
	}
	return p, nil
}
func (e Engine) Run(ctx context.Context, in c.Input, env c.Env) c.EngineResult {
	r := c.NewResult(e.Spec().Name())
	if _, err := e.Plan(in); err != nil {
		r.Fail(err)
		return r
	}
	if e.Kind == "find" {
		if in.Limit <= 0 {
			in.Limit = 10
		}
		people, err := discover(ctx, in, env, &r, "")
		if err != nil {
			r.Fail(err)
			return r
		}
		for _, p := range rank(people, in) {
			r.Add(p)
			if r.Count >= min(in.Limit, 25) {
				break
			}
		}
	} else {
		enrich(ctx, in, env, &r)
	}
	return r
}

type lookup struct {
	src    string
	run    func() ([]c.Person, error)
	report func() ([]c.Person, c.SearchReport, error)
}

func gather(r *c.EngineResult, tasks []lookup) ([]c.Person, error) {
	samples := make([][]c.Person, len(tasks))
	reports := make([]c.SearchReport, len(tasks))
	errs := make([]error, len(tasks))
	slots := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, t := range tasks {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if t.report != nil {
				samples[i], reports[i], errs[i] = t.report()
			} else {
				samples[i], errs[i] = t.run()
			}
		})
	}
	wg.Wait()
	var out []c.Person
	var failed error
	success := false
	for i, task := range tasks {
		rep, err := reports[i], errs[i]
		rep.Record(r)
		rows := samples[i]
		out = append(out, rows...)
		status := c.SourceStatus{ID: task.src, Status: c.SourceOK, Items: len(rows)}
		if err == nil || len(rows) > 0 {
			success = true
		}
		if err != nil {
			status.Status = c.SourceFailed
			status.Reason = err.Error()
			if code := c.ErrorFrom(err).ExitCode; code == c.ExitPolicy || code == c.ExitUpstreamRefused {
				status.Status = c.SourceBlocked
				failed = err
			} else if failed == nil {
				failed = err
			}
			if len(rep.Warnings) == 0 {
				r.Warn(fmt.Sprintf("%s: %v", task.src, err), true)
			}
		} else if len(rows) == 0 {
			status.Status = c.SourceEmpty
		}
		if len(rep.Sources) == 0 {
			r.Source(status)
		}
	}
	if success {
		return out, nil
	}
	return nil, failed
}
