// Package textx contains pure text, ranking and URL helpers.
package textx

import (
	"net/url"
	"strings"
)

// CanonicalURL strips fragments and tracking parameters without conflating
// path case, escaped slashes or repeated query values. Invalid URLs return "".
func CanonicalURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.Host = strings.ToLower(u.Host)
	if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.ForceQuery = false
	if q, err := url.ParseQuery(u.RawQuery); err == nil {
		for k := range q {
			key := strings.ToLower(k)
			if strings.HasPrefix(key, "utm_") || key == "fbclid" || key == "gclid" || key == "msclkid" || key == "dclid" {
				delete(q, k)
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// URLKey is for comparisons only; fetch the real scheme and path.
func URLKey(raw string) string {
	s := CanonicalURL(raw)
	if s == "" {
		return ""
	}
	u, _ := url.Parse(s)
	u.Scheme = "https"
	u.Host = strings.TrimPrefix(u.Host, "www.")
	if strings.HasSuffix(u.EscapedPath(), "/") {
		u.Path = strings.TrimSuffix(u.Path, "/")
		u.RawPath = strings.TrimSuffix(u.RawPath, "/")
	}
	return u.String()
}

func SameSite(host, seed string) bool {
	seed = strings.TrimPrefix(strings.ToLower(seed), "www.")
	host = strings.ToLower(host)
	return seed != "" && (host == seed || strings.HasSuffix(host, "."+seed))
}
