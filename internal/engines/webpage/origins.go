// Package webpage implements page reading, link inspection and bounded mapping.
package webpage

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

const (
	rawGithub = "https://raw.githubusercontent.com"
	githubAPI = "https://api.github.com"
	stackAPI  = "https://api.stackexchange.com"
	arxiv     = "https://arxiv.org"
)

var rewrites = []contracts.SourceSpec{
	{ID: "rewrite.github", Origins: []string{rawGithub, githubAPI}, Sends: []string{"public GitHub repository and file path"}, Default: true},
	{ID: "rewrite.arxiv", Origins: []string{arxiv}, Sends: []string{"paper identifier"}, Default: true},
	{ID: "rewrite.stack", Origins: []string{stackAPI}, Sends: []string{"site and question ID"}, Default: true},
}
var question = regexp.MustCompile(`^/(?:questions|q)/([0-9]+)(?:/|$)`)

func request(in contracts.Input, raw string, rewrite bool) contracts.HTTPRequest {
	r := contracts.HTTPRequest{URL: raw, Source: "directed", Method: "GET"}
	if in.String("ua") == "browser" {
		r.UA = contracts.UABrowser
	}
	if !rewrite {
		return r
	}
	u, err := url.Parse(raw)
	if err != nil || u.Port() != "" {
		return r
	}
	host := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	path := u.EscapedPath()
	switch {
	case host == "github.com" && in.UseSource(rewrites[0]):
		parts := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 5)
		if len(parts) == 5 && parts[2] == "blob" {
			r.Source = rewrites[0].ID
			r.URL = rawGithub + "/" + parts[0] + "/" + parts[1] + "/" + parts[3] + "/" + parts[4]
		}
	case host == "arxiv.org" && strings.HasPrefix(path, "/abs/") && in.UseSource(rewrites[1]):
		r.Source = rewrites[1].ID
		r.URL = arxiv + "/html/" + strings.TrimPrefix(path, "/abs/")
	case in.UseSource(rewrites[2]):
		site := ""
		switch host {
		case "stackoverflow.com", "superuser.com", "serverfault.com", "askubuntu.com", "mathoverflow.net":
			site = strings.Split(host, ".")[0]
		default:
			if strings.HasSuffix(host, ".stackexchange.com") {
				site = strings.TrimSuffix(host, ".stackexchange.com")
			}
		}
		if id := question.FindStringSubmatch(path); site != "" && id != nil {
			r.Source = rewrites[2].ID
			r.URL = stackAPI + "/2.3/questions/" + id[1] + "?filter=withbody&site=" + url.QueryEscape(site)
		}
	}
	return r
}
