// Package args validates typed arguments shared by CLI and MCP.
package args

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
)

func Duration(s string) (time.Duration, error) {
	switch s {
	case "day":
		s = "24h"
	case "week":
		s = "168h"
	case "month":
		s = "720h"
	case "year":
		s = "8760h"
	}
	if n, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil {
		if strings.HasSuffix(s, "d") {
			if n < 0 || n > 106751 {
				return 0, fmt.Errorf("duration out of range")
			}
			return time.Duration(n) * 24 * time.Hour, nil
		}
		s += "s"
	}
	return time.ParseDuration(s)
}

// Validate accepts the native ArgKind values. A variadic string is a
// sequence in the shell but a single query in the engine.
func Validate(spec c.EngineSpec, in *c.Input) error {
	for _, a := range spec.Args {
		v, ok := in.Args[a.Name]
		if !ok {
			if a.Required && a.Default == nil {
				return c.UsageError("missing " + a.Name)
			}
			continue
		}
		valid := true
		n, bound := 0, false
		switch a.Kind {
		case c.ArgString, c.ArgEnum:
			s, ok := v.(string)
			valid = ok && (!a.Required || strings.TrimSpace(s) != "") && (a.Kind != c.ArgEnum || slices.Contains(a.Enum, s))
		case c.ArgInt:
			n, valid = v.(int)
			bound = true
		case c.ArgList:
			l, ok := v.([]string)
			valid = ok && (!a.Required || len(l) > 0)
			n, bound = len(l), true
			for _, s := range l {
				valid = valid && strings.TrimSpace(s) != ""
			}
		case c.ArgBool:
			_, valid = v.(bool)
		case c.ArgKV:
			_, valid = v.(map[string]string)
		case c.ArgDuration:
			s, ok := v.(string)
			d, err := Duration(s)
			valid = ok && err == nil && d >= 0
			in.Args[a.Name] = d
		default:
			valid = false
		}
		if !valid {
			return c.UsageError("invalid " + a.Name + " (expected " + string(a.Kind) + ")")
		}
		if bound && (a.Min != nil && n < *a.Min || a.Max != nil && n > *a.Max) {
			return c.UsageError(a.Name + " outside allowed range")
		}
	}
	if in.Read < 0 || in.Read > spec.Directed.MaxDiscovered {
		return c.UsageError(fmt.Sprintf("read must be 0..%d", spec.Directed.MaxDiscovered))
	}
	if in.Limit < 0 {
		return c.UsageError("limit must be positive")
	}
	return nil
}

// LinkedInRoute recognizes only public LinkedIn paths, never a host name
// embedded in a query, a lookalike suffix, or URL userinfo.
func LinkedInRoute(s string) string {
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if host != "linkedin.com" && !strings.HasSuffix(host, ".linkedin.com") {
		return ""
	}
	kind, rest, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if rest == "" {
		return ""
	}
	switch kind {
	case "in":
		return "profile"
	case "company":
		return "company"
	case "jobs":
		return "job"
	}
	return ""
}
