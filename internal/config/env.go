// Package config is the only package that reads the process environment
// (zdrverify rule R9). It reads exactly five variables, each named by a
// literal below, and nothing else: no config files, no home directory.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Env is the complete configuration wirecall reads at startup.
type Env struct {
	// GitHubToken is optional. transport injects it only into requests to
	// https://api.github.com. Never logged or serialized.
	GitHubToken string `json:"-"`
	// SECUserAgent is the contact identity the SEC requires on sec.gov.
	SECUserAgent string `json:"sec_user_agent,omitempty"`
	// Search is the optional user-run search backend, nil if unset.
	Search *SearchBackend `json:"search,omitempty"`
	// NoColor is true when NO_COLOR is set to a non-empty value.
	NoColor bool `json:"no_color,omitempty"`
	// Term is the TERM value, used only for color and TTY decisions.
	Term string `json:"term,omitempty"`
}

// String never includes the token value.
func (e Env) String() string {
	token := "unset"
	if e.GitHubToken != "" {
		token = "set"
	}
	search := "unset"
	if e.Search != nil {
		search = string(e.Search.Kind) + " " + e.Search.Origin
	}
	return fmt.Sprintf("GITHUB_TOKEN=%s SEC_EDGAR_USER_AGENT=%q WIRECALL_SEARCH_URL=%s NO_COLOR=%t TERM=%q",
		token, e.SECUserAgent, search, e.NoColor, e.Term)
}

// Color reports whether ANSI color is allowed by the environment.
func (e Env) Color() bool { return !e.NoColor && e.Term != "dumb" }

// Load reads the allowlisted variables. An invalid WIRECALL_SEARCH_URL is
// an error (exit 3), never silently ignored.
func Load() (Env, error) {
	e := Env{
		GitHubToken:  strings.TrimSpace(os.Getenv("GITHUB_TOKEN")),
		SECUserAgent: strings.TrimSpace(os.Getenv("SEC_EDGAR_USER_AGENT")),
		Term:         os.Getenv("TERM"),
	}
	if v, ok := os.LookupEnv("NO_COLOR"); ok && v != "" {
		e.NoColor = true
	}
	if strings.ContainsAny(e.SECUserAgent, "\r\n") {
		return Env{}, errors.New("SEC_EDGAR_USER_AGENT must be a single line")
	}
	if strings.ContainsAny(e.GitHubToken, "\r\n \t") {
		return Env{}, errors.New("GITHUB_TOKEN contains whitespace")
	}
	if raw := strings.TrimSpace(os.Getenv("WIRECALL_SEARCH_URL")); raw != "" {
		b, err := ParseSearchURL(raw, false)
		if err != nil {
			return Env{}, fmt.Errorf("WIRECALL_SEARCH_URL: %w", err)
		}
		e.Search = b
	}
	return e, nil
}

// SearchKind selects the protocol spoken to the search backend.
type SearchKind string

const (
	SearchSearXNG SearchKind = "searxng" // GET /search?format=json
	SearchAx0s    SearchKind = "ax0s"    // ax0s-web-retrieval /v1/search and /v1/read
)

// SearchBackend is a parsed WIRECALL_SEARCH_URL. Origin is "scheme://host[:port]"
// and is the only origin the session's "local" class may contact. BasePath
// has no trailing slash ("" or "/searxng").
type SearchBackend struct {
	Kind     SearchKind `json:"kind"`
	Origin   string     `json:"origin"`
	BasePath string     `json:"base_path,omitempty"`
	Loopback bool       `json:"loopback"`
}

// URL joins the base path and an endpoint path such as "/search".
func (b SearchBackend) URL(path string) string { return b.Origin + b.BasePath + path }

// ParseSearchURL accepts "searxng+http://127.0.0.1:8888", "ax0s+http://[::1]:8890"
// or a bare "http://localhost:8888" (SearXNG). The host must be loopback
// (localhost, 127.0.0.0/8 or ::1) unless allowRemote is set, in which case
// a remote host must use https. Userinfo, query and fragment are rejected.
func ParseSearchURL(raw string, allowRemote bool) (*SearchBackend, error) {
	kind := SearchSearXNG
	rest := raw
	if prefix, after, ok := strings.Cut(raw, "+"); ok && !strings.Contains(prefix, "://") {
		switch SearchKind(strings.ToLower(prefix)) {
		case SearchSearXNG:
			kind = SearchSearXNG
		case SearchAx0s:
			kind = SearchAx0s
		default:
			return nil, fmt.Errorf("unknown backend kind %q (want searxng or ax0s)", prefix)
		}
		rest = after
	}
	u, err := url.Parse(rest)
	if err != nil {
		return nil, errors.New("not a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("scheme must be http or https, got %q", u.Scheme)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("must not contain credentials, a query or a fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, errors.New("missing host")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || port[0] == '0' {
			return nil, fmt.Errorf("invalid port %q", port)
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("empty port")
	}
	loopback := isLoopback(host)
	if !loopback {
		if !allowRemote {
			return nil, fmt.Errorf("host %q is not loopback; only a search backend on this machine is allowed", host)
		}
		if u.Scheme != "https" {
			return nil, errors.New("a remote search backend must use https")
		}
	}
	base := strings.TrimRight(u.EscapedPath(), "/")
	if strings.Contains(base, "/../") || strings.HasSuffix(base, "/..") || strings.Contains(base, "/./") {
		return nil, errors.New("path must not contain dot segments")
	}
	return &SearchBackend{Kind: kind, Origin: u.Scheme + "://" + strings.ToLower(u.Host), BasePath: base, Loopback: loopback}, nil
}

// isLoopback accepts localhost, canonical dotted-decimal 127.0.0.0/8 and
// ::1 (compressed or full). It avoids net/netip so this package stays
// outside the network import allowlist (rule R3).
func isLoopback(host string) bool {
	switch host {
	case "localhost", "::1", "0:0:0:0:0:0:0:1":
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) != 4 || parts[0] != "127" {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 || strconv.Itoa(n) != p {
			return false
		}
	}
	return true
}
