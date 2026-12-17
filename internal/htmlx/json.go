package htmlx

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ExtractJSONLD decodes every <script type="application/ld+json"> block,
// flattening top-level arrays and @graph. Malformed blocks are skipped.
// Call it before Sanitize, which removes scripts.
func ExtractJSONLD(doc *Node) []map[string]any {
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
		out = appendLD(out, v)
	}
	return out
}

func appendLD(out []map[string]any, v any) []map[string]any {
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if len(out) >= maxLD {
				break
			}
			out = appendLD(out, x)
		}
	case map[string]any:
		if g, ok := t["@graph"]; ok {
			return appendLD(out, g)
		}
		out = append(out, t)
	}
	return out
}

// ExtractScriptJSON finds marker in raw (e.g. "ytInitialData" or
// `id="__NEXT_DATA__"`) and decodes the first JSON object or array after it.
func ExtractScriptJSON(raw []byte, marker string) (json.RawMessage, bool) {
	if len(marker) == 0 {
		return nil, false
	}
	for attempt := 0; attempt < 32; attempt++ {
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
	quoted, escaped := false, false
	for _, b := range data {
		if escaped {
			escaped = false
			continue
		}
		if quoted && b == '\\' {
			escaped = true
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
