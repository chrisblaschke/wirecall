package people

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"net/mail"
	"net/url"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	li "github.com/chrisblaschke/wirecall/internal/engines/linkedin"
)

// Display links only. API traffic uses the origins declared in origins.go.
var nonEgressURIs = struct{ github, x, orcid string }{"https://github.com/", "https://x.com/", "https://orcid.org/"}

type githubUser struct {
	Login, Name, Company, Location, Bio, Blog, Email string
	HTML                                             string `json:"html_url"`
	Image                                            string `json:"avatar_url"`
	Twitter                                          string `json:"twitter_username"`
	Followers                                        int
}

func (g githubUser) person(u string) c.Person {
	p := c.Person{
		Name:      g.Name,
		Company:   g.Company,
		Location:  g.Location,
		About:     g.Bio,
		Website:   g.Blog,
		ImageURL:  g.Image,
		Followers: g.Followers,
		Profiles:  map[string]string{"github": cmp.Or(g.HTML, nonEgressURIs.github+g.Login)},
	}
	if g.Email != "" {
		p.Emails = []string{g.Email}
	}
	if g.Twitter != "" {
		p.Profiles["x"] = nonEgressURIs.x + g.Twitter
	}
	return attested(p, gh.ID, u)
}
func account(ctx context.Context, net c.Net, user string) (c.Person, error) {
	u := github + "/users/" + user
	var g githubUser
	if err := get(ctx, net, gh.ID, u, &g); err != nil {
		return c.Person{}, err
	}
	if !equal(g.Login, user) {
		return c.Person{}, fmt.Errorf("GitHub account mismatch")
	}
	return g.person(u), nil
}

type author struct{ Name, Email string }

func contributions(ctx context.Context, net c.Net, user, kind string) ([]c.Person, error) {
	u := github + "/users/" + user + "/" + kind
	var authors []author
	if kind == "events/public" {
		var events []struct {
			Type    string
			Actor   struct{ Login string }
			Payload struct{ Commits []struct{ Author author } }
		}
		if err := get(ctx, net, gh.ID, u, &events); err != nil {
			return nil, err
		}
		for _, ev := range events {
			if ev.Type != "PushEvent" || !equal(ev.Actor.Login, user) {
				continue
			}
			for _, commit := range ev.Payload.Commits {
				authors = append(authors, commit.Author)
			}
		}
	} else {
		var repos []struct {
			Name  string
			Fork  bool
			Owner struct{ Login string }
		}
		if err := get(ctx, net, gh.ID, u, &repos); err != nil {
			return nil, err
		}
		for _, repo := range repos {
			if repo.Fork || repo.Name == "" || !equal(repo.Owner.Login, user) || strings.ContainsAny(repo.Name, "/\\") || repo.Name == ".." || repo.Name == "." {
				continue
			}
			u = github + "/repos/" + user + "/" + url.PathEscape(repo.Name) + "/commits?author=" + user + "&per_page=5"
			var commits []struct {
				Author struct{ Login string }
				Commit struct{ Author author }
			}
			if err := get(ctx, net, gh.ID, u, &commits); err != nil {
				return nil, err
			}
			for _, commit := range commits {
				if equal(commit.Author.Login, user) {
					authors = append(authors, commit.Commit.Author)
				}
			}
			break
		}
	}
	var out []c.Person
	for _, a := range authors {
		addr, err := mail.ParseAddress(a.Email)
		if err != nil || addr.Address != a.Email || strings.HasSuffix(strings.ToLower(a.Email), "@users.noreply.github.com") {
			continue
		}
		p := c.Person{Name: a.Name, Emails: []string{a.Email}}
		if kind == "repos" {
			p.Profiles = map[string]string{"github": nonEgressURIs.github + user}
		}
		out = append(out, attested(p, gh.ID, u))
	}
	return out, nil
}

func gravatar(ctx context.Context, net c.Net, address string) ([]c.Person, error) {
	u := fmt.Sprintf("%s/v3/profiles/%x", avatar, sha256.Sum256([]byte(address)))
	var g struct {
		Name     string `json:"display_name"`
		Avatar   string `json:"avatar_url"`
		About    string `json:"description"`
		Location string
		Profile  string                 `json:"profile_url"`
		Accounts []struct{ URL string } `json:"verified_accounts"`
	}
	if err := get(ctx, net, gv.ID, u, &g); err != nil {
		return nil, err
	}
	p := c.Person{Name: g.Name, ImageURL: g.Avatar, Location: g.Location, About: g.About}
	if g.Profile != "" {
		p.Profiles = map[string]string{"gravatar": g.Profile}
	}
	for _, a := range g.Accounts {
		link(&p, a.URL)
	}
	if p.Name == "" && len(p.Profiles) == 0 && p.LinkedInURL == "" {
		return nil, nil
	}
	return []c.Person{attested(p, gv.ID, u)}, nil
}

func proofs(ctx context.Context, net c.Net, user string) ([]c.Person, error) {
	u := keybase + "/_/api/1.0/user/lookup.json?github=" + url.QueryEscape(user)
	var data struct {
		Them []struct {
			Basics  struct{ Username string }
			Profile struct {
				Name     string `json:"full_name"`
				Location string
			}
			Proofs struct {
				All []struct {
					ProofType string `json:"proof_type"`
					Name      string `json:"nametag"`
					URL       string `json:"service_url"`
				}
			} `json:"proofs_summary"`
		}
	}
	if err := get(ctx, net, kb.ID, u, &data); err != nil {
		return nil, err
	}
	for _, v := range data.Them {
		if v.Basics.Username == "" {
			continue
		}
		p := c.Person{Name: v.Profile.Name, Location: v.Profile.Location, Profiles: map[string]string{"keybase": keybase + "/" + v.Basics.Username}}
		verified := false
		for _, proof := range v.Proofs.All {
			if proof.ProofType == "github" && equal(proof.Name, user) {
				verified = true
			}
			if proof.URL != "" {
				link(&p, proof.URL)
			}
		}
		if verified {
			return []c.Person{attested(p, kb.ID, u)}, nil
		}
	}
	return nil, nil
}

func direct(ctx context.Context, in c.Input, env c.Env, kind, value string, r *c.EngineResult) c.Person {
	var tasks []lookup
	switch kind {
	case "site":
		tasks = append(tasks, lookup{src: "directed", run: func() ([]c.Person, error) { return site(ctx, env.Net, "directed", value, false) }})
	case "email":
		if in.UseSource(gv) {
			tasks = append(tasks, lookup{src: gv.ID, run: func() ([]c.Person, error) { return gravatar(ctx, env.Net, value) }})
		}
	case "linkedin":
		sub := in
		sub.Args = map[string]any{"target": []string{value}}
		result := (li.Engine{Kind: "profile"}).Run(ctx, sub, env)
		r.Sources = append(r.Sources, result.Sources...)
		for _, warning := range result.Warnings {
			r.Warn(warning, true)
		}
		if result.Error != nil {
			r.Fail(result.Error)
			return c.Person{}
		}
		if len(result.Items) > 0 {
			return result.Items[0].(c.Person)
		}
	case "github":
		if in.UseSource(gh) {
			tasks = append(tasks, lookup{src: gh.ID, run: func() ([]c.Person, error) {
				p, err := account(ctx, env.Net, value)
				if err != nil {
					return nil, err
				}
				return []c.Person{p}, nil
			}})
			for _, kind := range []string{"events/public", "repos"} {
				tasks = append(tasks, lookup{src: gh.ID, run: func() ([]c.Person, error) { return contributions(ctx, env.Net, value, kind) }})
			}
		}
		if in.UseSource(kb) {
			tasks = append(tasks, lookup{src: kb.ID, run: func() ([]c.Person, error) { return proofs(ctx, env.Net, value) }})
		}
	}
	var p c.Person
	people, err := gather(r, tasks)
	if err != nil {
		r.Fail(err)
		return p
	}
	for _, v := range people {
		// A push can contain other people's commits. Event-only addresses need
		// an exact author name as well as the matching public push actor.
		if kind == "github" && len(v.Profiles) == 0 && !equal(v.Name, p.Name) {
			continue
		}
		li.MergePerson(&p, v)
	}
	return p
}

func enrich(ctx context.Context, in c.Input, env c.Env, r *c.EngineResult) {
	kind, value := identify(in.String("target"))
	p := direct(ctx, in, env, kind, value, r)
	if r.Error != nil {
		return
	}
	if deep(in) {
		if kind != "site" {
			if k, u := identify(p.Website); k == "site" {
				pages, _ := gather(r, []lookup{{src: "discovered", run: func() ([]c.Person, error) { return site(ctx, env.Net, "discovered", u, false) }}})
				for _, v := range pages {
					li.MergePerson(&p, v)
				}
			}
		}
		for _, target := range []string{p.LinkedInURL, p.Profiles["github"]} {
			k, u := identify(target)
			if k == kind || k != "github" && k != "linkedin" {
				continue
			}
			sub := c.NewResult(r.Command)
			extra := direct(ctx, in, env, k, u, &sub)
			r.Sources = append(r.Sources, sub.Sources...)
			for _, warning := range sub.Warnings {
				r.Warn(warning, true)
			}
			if sub.Error != nil {
				r.Warn(sub.Error.Message, true)
				continue
			}
			li.MergePerson(&p, extra)
		}
	}
	if p.Name != "" {
		q := in
		q.Args = map[string]any{"name": p.Name}
		// Re-query independent directories by public name, not raw email.
		people, _ := discover(ctx, q, env, r, p.Profiles["github"])
		for _, v := range people {
			if matches(p, v) {
				li.MergePerson(&p, v)
			}
		}
	}
	if len(p.Evidence) == 0 {
		r.Fail(c.NotFoundError("no public identity could be corroborated"))
		return
	}
	p.Confidence = max(p.Confidence, confidence(p, in))
	r.Add(p)
}
