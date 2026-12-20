package htmlx

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/textx"
)

// ExtractJSONLD decodes every <script type="application/ld+json"> block,
// flattening top-level arrays and @graph. Malformed blocks are skipped.
// Call it before Sanitize, which removes scripts.
func ExtractJSONLD(doc *Node) []map[string]any {
	return extractJSONLD(doc, false)
}

func extractJSONLD(doc *Node, keepSubjects bool) []map[string]any {
	var out []map[string]any
	remaining := maxJSON
	for _, s := range doc.Find("script") {
		if len(out) >= maxLD || remaining <= 0 {
			break
		}
		typ, _ := s.Attr("type")
		typ, _, _ = strings.Cut(typ, ";")
		if !strings.EqualFold(strings.TrimSpace(typ), "application/ld+json") {
			continue
		}
		if len(s.Children) == 0 || len(s.Children[0].Data) > remaining {
			continue
		}
		raw := strings.TrimSpace(s.Text())
		remaining -= len(raw)
		raw = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(raw, "<!--"), "-->"))
		raw = strings.TrimSuffix(raw, ";")
		var v any
		data := []byte(raw)
		if !boundedJSON(data) || json.Unmarshal(data, &v) != nil {
			continue
		}
		out = appendLD(out, v, keepSubjects)
	}
	return out
}

func appendLD(out []map[string]any, v any, keepSubjects bool) []map[string]any {
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if len(out) >= maxLD {
				break
			}
			out = appendLD(out, x, keepSubjects)
		}
	case map[string]any:
		if g, ok := t["@graph"]; ok {
			// Graph containers can declare a page subject. Keep this only for
			// selection; the public scrape still returns flattened nodes.
			if keepSubjects && t["mainEntity"] != nil {
				out = append(out, t)
				if len(out) >= maxLD {
					return out
				}
			}
			return appendLD(out, g, keepSubjects)
		}
		out = append(out, t)
	}
	return out
}

// LDValues treats a scalar JSON-LD property as a single value.
func LDValues(v any) []any {
	if vs, ok := v.([]any); ok {
		return vs
	}
	if v == nil {
		return nil
	}
	return []any{v}
}

// HasType accepts scalar and array schema.org types, not suffix matches.
func HasType(node map[string]any, kinds ...string) bool {
	for _, v := range LDValues(node["@type"]) {
		t, _ := v.(string)
		for _, kind := range kinds {
			if t == kind || t == "https://schema.org/"+kind || t == "http://schema.org/"+kind {
				return true
			}
		}
	}
	return false
}

// LDGraph holds a single document, without expanding or mutating its nodes.
type LDGraph struct {
	Nodes []map[string]any
	ids   map[string]map[string]any
}

// Entities indexes only this document's bounded, flattened JSON-LD.
func Entities(doc *Node) LDGraph {
	g := LDGraph{Nodes: extractJSONLD(doc, true)}
	for _, n := range g.Nodes {
		if id := ldID(n); id != "" && len(n) > len(g.ids[id]) {
			if g.ids == nil {
				g.ids = make(map[string]map[string]any)
			}
			g.ids[id] = n
		}
	}
	return g
}

// ResolveRef follows a single local edge. Inline objects and literals pass through.
func (g LDGraph) ResolveRef(v any) any {
	if ref := g.ids[ldID(v)]; ref != nil {
		if m, ok := v.(map[string]any); !ok || len(ref) > len(m) {
			return ref
		}
	}
	return v
}

func ldID(v any) string {
	if n, ok := v.(map[string]any); ok {
		v = n["@id"]
	}
	id, _ := v.(string)
	return id
}

// Select prefers the page's explicit subject, then URL, host and heading
// evidence in that order. Don't guess between equally plausible entities.
func (g LDGraph) Select(target, heading string, kinds ...string) map[string]any {
	if len(g.Nodes) == 0 {
		return nil
	}
	key := textx.URLKey(target)
	base, _ := url.Parse(strings.TrimSpace(target))
	authors := map[string]bool{}
	for _, n := range g.Nodes {
		for _, v := range LDValues(n["author"]) {
			if id := ldID(v); id != "" {
				authors[id] = true
			}
		}
		for _, v := range LDValues(n["mainEntity"]) {
			main, _ := g.ResolveRef(v).(map[string]any)
			page := cmp.Or(ldID(n["url"]), ldID(n))
			if HasType(main, kinds...) && (page == "" || textx.URLKey(resolve(base, page)) == key) {
				return main
			}
		}
	}

	var best map[string]any
	score := 0
	for _, n := range g.Nodes {
		if !HasType(n, kinds...) {
			continue
		}
		name, _ := n["name"].(string)
		if name == "" {
			first, _ := n["givenName"].(string)
			last, _ := n["familyName"].(string)
			name = strings.TrimSpace(first + " " + last)
		}
		rank := urlRank(n, base, key)
		if name != "" && strings.EqualFold(strings.TrimSpace(name), strings.TrimSpace(heading)) {
			rank++
		} else if authors[ldID(n)] {
			continue
		}
		if rank > score {
			best, score = n, rank
		} else if rank == score {
			best = nil
		}
	}
	return best
}

// Leave one point between tiers so heading matches can break ties.
func urlRank(n map[string]any, base *url.URL, key string) int {
	rank := 1
	if key == "" {
		return rank
	}
	host := func(u *url.URL) string { return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") }
	for _, field := range []string{"url", "@id", "sameAs"} {
		for _, v := range LDValues(n[field]) {
			raw := ldID(v)
			if raw == "" || raw[0] == '#' {
				continue
			}
			u := resolveURL(base, raw)
			if u == nil || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || host(u) != host(base) {
				continue
			}
			if textx.URLKey(u.String()) == key {
				return 5
			}
			rank = 3
		}
	}
	return rank
}

// ExtractScriptJSON finds marker in raw (e.g. "ytInitialData" or
// `id="__NEXT_DATA__"`) and decodes the first JSON object or array after it.
func ExtractScriptJSON(raw []byte, marker string) (json.RawMessage, bool) {
	if len(marker) == 0 {
		return nil, false
	}
	for range 32 {
		_, rest, ok := bytes.Cut(raw, []byte(marker))
		if !ok {
			break
		}
		raw = rest
		i := bytes.IndexAny(rest[:min(len(rest), 512)], "{[")
		if i < 0 || bytes.Contains(bytes.ToLower(rest[:i]), []byte("</script")) {
			continue
		}
		data := rest[i:min(i+maxJSON, len(rest))]
		if !boundedJSON(data) {
			continue
		}
		var msg json.RawMessage
		if json.NewDecoder(bytes.NewReader(data)).Decode(&msg) == nil {
			return msg, true
		}
	}
	return nil, false
}

const maxJSON = 4 << 20
const maxLD = 512

// Reject pathological nesting before allocating a tree of interface values.
func boundedJSON(data []byte) bool {
	depth := 0
	quoted := false
	for i := 0; i < len(data); i++ {
		b := data[i]
		if quoted && b == '\\' {
			i++ // escaped byte
			continue
		}
		if b == '"' {
			quoted = !quoted
			continue
		}
		if quoted {
			continue
		}
		switch b {
		case '[', '{':
			depth++
			if depth > 96 {
				return false
			}
		case ']', '}':
			depth--
			if depth == 0 {
				return true
			}
		}
	}
	return false
}
