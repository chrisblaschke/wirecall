package textx

import (
	"encoding/base64"
	"net/url"
	"strings"
)

// Unwrap recognizes specific redirects only. Never interpret an arbitrary
// site's query parameters as a different destination.
func Unwrap(raw string) string {
	for range 3 {
		// Redirects need a query or an archive path. Leave escaped paths to
		// url.Parse; ordinary result URLs need no second parse.
		if !strings.ContainsAny(raw, "?%") && !strings.Contains(raw, "/web/") {
			break
		}
		u, err := url.Parse(raw)
		if err != nil {
			break
		}
		var dest string
		switch host := u.Hostname(); {
		case SameSite(host, "duckduckgo.com") || host == "" && strings.HasPrefix(u.Path, "/l/"):
			dest = u.Query().Get("uddg")
		case SameSite(host, "bing.com"):
			if b, ok := strings.CutPrefix(u.Query().Get("u"), "a1"); ok {
				b = strings.TrimRight(b, "=")
				data, err := base64.RawURLEncoding.DecodeString(b)
				if err != nil {
					data, err = base64.RawStdEncoding.DecodeString(b)
				}
				if err == nil {
					dest = string(data)
				}
			}
		case strings.EqualFold(host, "web.archive.org"):
			if p, ok := strings.CutPrefix(u.EscapedPath(), "/web/"); ok {
				_, dest, _ = strings.Cut(p, "/")
				if u.RawQuery != "" {
					dest += "?" + u.RawQuery
				}
			}
		}
		if CanonicalURL(dest) == "" {
			break
		}
		raw = dest
	}
	return raw
}
