package transport

import (
	"net/http"
	"slices"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Engine headers outside this list are dropped. Referer, Cookie,
// Authorization and User-Agent can never come from an engine.
var allowedHeaders = []string{"Accept", "Accept-Language", "Content-Type"}

// User-Agent strings per profile. The browser string is a current desktop
// Chrome; bump it with each release.
var (
	uaDefault = "wirecall/" + contracts.Version + " (+" + contracts.ProjectURL + ")"
	uaBot     = "wirecall-bot/" + contracts.Version + " (+" + contracts.ProjectURL + ")"
	uaBrowser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)

// setHeaders applies the allowlist, the User-Agent profile, gzip, and the
// two pinned credentials. Credentials are chosen per hop and go only to a
// fixed-class request whose named source declares that hop's exact origin,
// so a redirect, a directed or discovered URL, or a source that merely
// shares the session never carries them.
func (s *Session) setHeaders(h http.Header, r contracts.HTTPRequest, class, origin string) error {
	for k, v := range r.Header {
		for _, name := range allowedHeaders {
			if strings.EqualFold(k, name) && !strings.ContainsAny(v, "\r\n") {
				h.Set(name, v)
			}
		}
	}
	ua := uaDefault
	switch r.UA {
	case contracts.UABrowser:
		ua = uaBrowser
	case contracts.UABot:
		ua = uaBot
	}
	h.Set("User-Agent", ua)
	h.Set("Accept-Encoding", "gzip")
	if class != contracts.ClassFixed || !slices.Contains(s.fixed[r.Source], origin) {
		return nil
	}
	switch {
	case origin == originGitHubAPI && s.o.Config.GitHubToken != "":
		h.Set("Authorization", "Bearer "+s.o.Config.GitHubToken)
	case slices.Contains(secOrigins, origin):
		if s.o.Config.SECUserAgent == "" {
			return contracts.ConfigError("SEC_EDGAR_USER_AGENT is required for sec.gov",
				"export SEC_EDGAR_USER_AGENT='Your Name you@example.com'")
		}
		h.Set("User-Agent", s.o.Config.SECUserAgent)
	}
	return nil
}
