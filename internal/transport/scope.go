package transport

import (
	"errors"
	"html"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// target is a parsed, normalized request URL.
type target struct {
	u      *url.URL // host rewritten to its ASCII form, fragment dropped
	host   string   // normalized host without brackets
	port   int
	origin string // scheme://host[:port], port omitted when default
}

func parseTarget(raw string) (target, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil {
		return target{}, errors.New("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return target{}, errors.New("scheme must be http or https")
	}
	host, err := normalizeHost(u.Hostname())
	if err != nil {
		return target{}, err
	}
	port := 443
	if u.Scheme == "http" {
		port = 80
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || p[0] == '0' {
			return target{}, errors.New("invalid port")
		}
		port = n
	} else if strings.HasSuffix(u.Host, ":") {
		return target{}, errors.New("empty port")
	}
	hostport := host
	if strings.Contains(host, ":") {
		hostport = "[" + host + "]"
	}
	if (u.Scheme == "https" && port != 443) || (u.Scheme == "http" && port != 80) {
		hostport = net.JoinHostPort(host, strconv.Itoa(port))
	}
	u.Host, u.Fragment, u.RawFragment = hostport, "", ""
	return target{u: u, host: host, port: port, origin: u.Scheme + "://" + hostport}, nil
}

// defaultPort reports https:443, or http:80 when plain HTTP is allowed.
func (t target) defaultPort(allowHTTP bool) bool {
	return (t.u.Scheme == "https" && t.port == 443) || (allowHTTP && t.u.Scheme == "http" && t.port == 80)
}

// originMatch compares against "https://host" or "https://*.suffix"; the
// wildcard matches strict subdomains only.
func originMatch(pattern string, t target) bool {
	if t.u.Scheme != "https" || t.port != 443 {
		return false
	}
	host, ok := strings.CutPrefix(pattern, "https://")
	if !ok {
		return false
	}
	if suffix, wild := strings.CutPrefix(host, "*."); wild {
		return strings.HasSuffix(t.host, "."+suffix)
	}
	return t.host == host
}

func anyOrigin(patterns []string, t target) bool {
	for _, p := range patterns {
		if originMatch(p, t) {
			return true
		}
	}
	return false
}

// site strips a leading "www." so example.com and www.example.com share scope.
func site(host string) string { return strings.TrimPrefix(host, "www.") }

func withinSite(host, s string) bool { return host == s || strings.HasSuffix(host, "."+s) }

// seedHost extracts a host from a Target argument value. It is tolerant:
// URLs give their host, anything with '@' gives the domain after the last
// '@', a dotted bare host is taken as is, and other values (slugs, names,
// "github:user") are not seeds.
func seedHost(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, "http://"), strings.HasPrefix(v, "https://"):
		if t, err := parseTarget(v); err == nil {
			return t.host
		}
		return ""
	case strings.Contains(v, "://"):
		return ""
	case strings.Contains(v, "@"):
		v = v[strings.LastIndexByte(v, '@')+1:]
	}
	if !strings.Contains(v, ".") || strings.ContainsAny(v, "/:?# ") {
		return ""
	}
	h, err := normalizeHost(v)
	if err != nil {
		return ""
	}
	return h
}

// seedsFrom returns the hosts named by Target arguments.
func seedsFrom(spec contracts.EngineSpec, in contracts.Input) []string {
	var out []string
	for _, a := range spec.Args {
		if a.Target == contracts.TargetNone {
			continue
		}
		for _, v := range in.List(a.Name) {
			if h := seedHost(v); h != "" {
				out = append(out, h)
			}
		}
	}
	return out
}

// corpusText prepares a fixed response for the discovered check: HTML
// entities, JSON "\/" and "\u0026" escapes are undone, and the
// percent-decoded form is appended when different.
func corpusText(body []byte) string {
	s := strings.NewReplacer(`\/`, "/", `\u0026`, "&", `\u003d`, "=").Replace(string(body))
	s = html.UnescapeString(s)
	if d := percentDecode(s); d != s {
		s += "\n" + d
	}
	return s
}

// percentDecode decodes valid %XX escapes and leaves anything else as is.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// observedIn reports whether url occurs in text as a whole URL or a path
// prefix of one: the match must not be followed by a host or path
// character, so "https://a.com" never matches "https://a.com.evil.net".
func observedIn(text, url string) bool {
	for off := 0; ; {
		i := strings.Index(text[off:], url)
		if i < 0 {
			return false
		}
		end := off + i + len(url)
		if end == len(text) || !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~%/", rune(text[end])) {
			return true
		}
		off += i + 1
	}
}
