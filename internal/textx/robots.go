package textx

import (
	"net/url"
	"strings"
)

type robotRule struct {
	pattern string
	allow   bool
	size    int
}
type Robots struct {
	Sitemaps []string
	rules    []robotRule
}

// ParseRobots merges all matching groups, falling back to * only if
// no specific group matched. agent is the crawler product token.
func ParseRobots(body, agent string) Robots {
	var r Robots
	var fallback []robotRule
	specific, star, seenRules, found := false, false, false, false
	// RFC 9309 requires support for at least 500 KiB.
	body = body[:min(len(body), 512<<10)]
	body = strings.ReplaceAll(strings.TrimPrefix(body, "\ufeff"), "\r", "\n")
	for line := range strings.SplitSeq(body, "\n") {
		line, _, _ = strings.Cut(line, "#")
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "user-agent":
			if seenRules {
				specific, star, seenRules = false, false, false
			}
			star = star || value == "*"
			specific = specific || strings.EqualFold(value, agent)
			found = found || specific
		case "sitemap":
			if value != "" {
				r.Sitemaps = append(r.Sitemaps, value)
			}
		case "disallow", "allow":
			seenRules = true
			if !strings.HasPrefix(value, "/") {
				continue
			}
			pattern := robotPath(value)
			rule := robotRule{pattern: pattern, allow: strings.EqualFold(strings.TrimSpace(name), "allow"), size: len(strings.TrimSuffix(pattern, "$")) - strings.Count(pattern, "*")}
			if specific {
				r.rules = append(r.rules, rule)
			} else if star {
				fallback = append(fallback, rule)
			}
		}
	}
	if !found {
		r.rules = fallback
	}
	return r
}

// Allowed accepts a complete URL or a path plus optional query.
func (r Robots) Allowed(raw string) bool {
	if u, err := url.Parse(raw); err == nil {
		raw = u.RequestURI()
	}
	path := robotPath(raw)
	if path == "/robots.txt" {
		return true
	}
	allow, longest := true, -1
	for _, rule := range r.rules {
		size := rule.size
		if (size > longest || size == longest && rule.allow) && matchesPath(path, rule.pattern) {
			longest, allow = size, rule.allow
		}
	}
	return allow
}

// Match literal chunks between wildcards; unlike filepath.Match, '*' spans '/'.
func matchesPath(path, p string) bool {
	p, anchored := strings.CutSuffix(p, "$")
	first, tail, star := strings.Cut(p, "*")
	if !strings.HasPrefix(path, first) {
		return false
	}
	path = path[len(first):]
	if !star {
		return !anchored || path == ""
	}
	for {
		part, rest, more := strings.Cut(tail, "*")
		if !more && anchored {
			return strings.HasSuffix(path, part)
		}
		_, suffix, ok := strings.Cut(path, part)
		if !ok {
			return false
		}
		if !more {
			return true
		}
		path, tail = suffix, rest
	}
}

// Normalize percent-encoding of unreserved octets only. An encoded slash
// must not become a path separator. Raw UTF-8 and escapes compare alike.
func robotPath(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) {
			if decoded, err := url.PathUnescape(s[i : i+3]); err == nil {
				c = decoded[0]
				i += 2
				if !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~", rune(c)) {
					b.WriteByte('%')
					b.WriteByte(hex[c>>4])
					b.WriteByte(hex[c&15])
					continue
				}
			}
		}
		if c >= 128 || c == ' ' {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
