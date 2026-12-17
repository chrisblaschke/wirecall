package email

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
)

const gravatar = "https://api.gravatar.com"
const openpgp = "https://keys.openpgp.org"

var avatar = c.SourceSpec{ID: "gravatar", Origins: []string{gravatar}, Sends: []string{"SHA-256 of the normalized email"}, Default: true}
var key = c.SourceSpec{ID: "openpgp", Origins: []string{openpgp}, Sends: []string{"the full email address, including inferred candidates"}, Default: true}

type Engine struct {
	Kind  string
	Index []c.SourceSpec
}

func (e Engine) Spec() c.EngineSpec {
	s := c.EngineSpec{
		Path:        []string{"email", e.Kind},
		MaxRequests: 160,
		Directed:    c.DirectedSpec{Scope: c.ScopeSameSite, DNS: true, SMTP: true},
		Sources:     []c.SourceSpec{key, avatar},
	}
	if e.Kind == "find" {
		s.ItemType, s.DefaultLimit, s.MaxLimit = c.ItemEmail, 5, 10
		s.Summary = "Find published addresses and rank inferred patterns separately."
		s.Directed.MaxPages = 7
		s.Sources = append(s.Sources, e.Index...)
		s.Args = []c.ArgSpec{
			{Name: "name", Help: "First and last name", Kind: c.ArgString, Positional: true, Required: true},
			{Name: "domain", Help: "Company domain", Kind: c.ArgString, Required: true, Target: c.TargetDomain},
			{Name: "verify", Help: "Check DNS, Gravatar and SMTP for top matches", Kind: c.ArgBool, Default: true},
		}
		s.Examples = []c.Example{{Title: "Find email candidates", CLI: `wirecall email find "Alex Smith" --domain example.org`, Args: map[string]any{"name": "Alex Smith", "domain": "example.org"}}}
	} else {
		s.ItemType = c.ItemEmailCheck
		s.Summary = "Check email syntax, mail routing and optional recipient acceptance. No message is sent."
		s.Args = []c.ArgSpec{{Name: "email", MCPName: "emails", Help: "Address to check", Kind: c.ArgList, Positional: true, Variadic: true, Required: true, Target: c.TargetEmail, Max: new(25)}}
		s.Examples = []c.Example{{Title: "Check mail routing", CLI: "wirecall email verify info@example.org --no-smtp", Args: map[string]any{"email": []string{"info@example.org"}, "no-smtp": true}}}
	}
	s.Args = append(s.Args,
		c.ArgSpec{Name: "no-smtp", Kind: c.ArgBool, Help: "Skip recipient probes"},
		c.ArgSpec{Name: "helo", Kind: c.ArgString, Help: "SMTP greeting name"},
		c.ArgSpec{Name: "no-catch-all-probe", Kind: c.ArgBool, Help: "Skip random control recipient"},
		c.ArgSpec{Name: "no-gravatar", Kind: c.ArgBool, Help: "Skip Gravatar lookup"},
		c.ArgSpec{Name: "no-pgp", Kind: c.ArgBool, Help: "Do not disclose addresses to OpenPGP"},
	)
	s.MCP = &c.MCPSpec{Tool: "email_" + e.Kind, Title: s.Name(), Description: s.Summary, ReadOnly: true, OpenWorld: true}
	return s
}

func (e Engine) Plan(in c.Input) (c.EnginePlan, error) {
	s := e.Spec()
	p := c.EnginePlan{Command: s.Name(), MaxRequests: s.MaxRequests, Notes: []string{"Never sends message DATA, VRFY, EXPN or AUTH."}}
	verify := e.Kind == "verify" || in.Bool("verify", true)
	domains := []string{}
	if e.Kind == "find" {
		d := domain(in)
		if !validDomain(d) || len(candidates(in)) == 0 {
			return p, c.UsageError("provide a first and last name and a valid --domain")
		}
		domains = append(domains, d)
		for _, path := range paths {
			p.Targets = append(p.Targets, c.PlannedAction{
				Kind:   c.EventHTTP,
				Method: "GET",
				Class:  c.ClassDirected,
				Source: "directed",
				Target: "https://" + d + path,
				Sends:  []string{"public page path"},
			})
		}
	} else {
		if len(in.List("email")) == 0 || len(in.List("email")) > 25 {
			return p, c.UsageError("provide 1 to 25 addresses")
		}
		for _, address := range in.List("email") {
			if d, ok := parse(address); ok {
				domains = append(domains, d)
			}
		}
		if len(domains) == 0 {
			return p, nil
		}
	}
	localPlanned := false
	for _, src := range s.Sources {
		if !in.UseSource(src) || src.ID == avatar.ID && (!verify || in.Bool("no-gravatar", false)) || src.ID == key.ID && in.Bool("no-pgp", false) {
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
		for _, origin := range src.Origins {
			p.Targets = append(p.Targets, c.PlannedAction{Kind: c.EventHTTP, Method: "GET", Class: c.ClassFixed, Source: src.ID, Target: origin, Sends: src.Sends})
		}
	}
	if !verify {
		return p, nil
	}
	for _, d := range domains {
		for _, q := range append(queries(d), implicitMXQueries(d)...) {
			note := ""
			if q.Type == "A" || q.Type == "AAAA" {
				note = "Only if no MX record is published"
			}
			p.Targets = append(p.Targets, c.PlannedAction{
				Kind:   c.EventDNS,
				Class:  c.ClassDirected,
				Target: q.Name,
				QType:  q.Type,
				Note:   note,
				Sends:  []string{"domain and DNS record type"},
			})
		}
		if !in.Bool("no-smtp", false) {
			sends := []string{"HELO name and recipient addresses"}
			if !in.Bool("no-catch-all-probe", false) {
				sends = append(sends, "random control recipient")
			}
			p.Targets = append(p.Targets, c.PlannedAction{Kind: c.EventSMTP, Class: c.ClassDirected, Target: "<MX of " + d + ">:25", Sends: sends})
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
		find(ctx, in, env, &r)
		return r
	}
	for _, v := range verify(ctx, in, env, in.List("email"), nil, &r) {
		r.Add(v)
	}
	return r
}

func proofURL(src c.SourceSpec, address string) string {
	if src.ID == key.ID {
		return openpgp + "/vks/v1/by-email/" + url.PathEscape(address)
	}
	return fmt.Sprintf("%s/v3/profiles/%x", gravatar, sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(address)))))
}
