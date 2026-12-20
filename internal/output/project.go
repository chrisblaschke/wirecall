package output

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ProjectFields keeps only the given dot paths, such as "name" or "owner.login".
//
// A list of objects is projected item by item, and a path that crosses a list
// is applied to each element ("items.title"). Missing paths are left out.
// Fields may also be comma-separated ("a,b.c"). With no fields, data is
// returned unchanged. Typed values are converted to their JSON shape first.
func ProjectFields(data any, fields []string) any {
	keys := splitFields(fields)
	if len(keys) == 0 || data == nil {
		return data
	}
	fieldsByKey := selection{}
	for _, key := range keys {
		fieldsByKey.add(key)
	}
	return mapItems(normalize(data), func(item any) any {
		v := normalize(item)
		if _, ok := v.(map[string]any); !ok {
			return v
		}
		out, _ := fieldsByKey.pick(v)
		return out
	})
}

func mapItems(data any, project func(any) any) any {
	if list, ok := data.([]any); ok {
		rows := make([]any, len(list))
		for i, item := range list {
			rows[i] = project(item)
		}
		return rows
	}
	return project(data)
}

// splitFields flattens comma-separated field lists and drops empty entries.
func splitFields(fields []string) []string {
	var out []string
	for _, f := range fields {
		for p := range strings.SplitSeq(f, ",") {
			if p = strings.Trim(strings.TrimSpace(p), "."); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// A nil child selects the whole field, overriding any narrower paths.
// Build the selection once so sibling paths share the same output object.
type selection map[string]selection

func (s selection) add(path string) {
	for s != nil {
		key, rest, nested := strings.Cut(path, ".")
		if !nested {
			s[key] = nil
			return
		}
		if _, ok := s[key]; !ok {
			s[key] = selection{}
		}
		s, path = s[key], rest
	}
}

func (s selection) pick(v any) (any, bool) {
	if s == nil {
		return v, true
	}
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, child := range s {
			if x, ok := t[k]; ok {
				if sub, ok := child.pick(x); ok {
					out[k] = sub
				}
			}
		}
		return out, len(out) > 0
	case []any:
		out := make([]any, len(t))
		found := false
		for i, item := range t {
			if sub, ok := s.pick(item); ok {
				out[i], found = sub, true
			}
		}
		return out, found
	}
	return nil, false
}

// lookup reads a dot path; across lists it collects each element's value.
func lookup(v any, path []string) (any, bool) {
	if len(path) == 0 {
		return v, true
	}
	switch t := v.(type) {
	case map[string]any:
		child, ok := t[path[0]]
		if !ok {
			return nil, false
		}
		return lookup(child, path[1:])
	case []any:
		var out []any
		for _, item := range t {
			if x, ok := lookup(item, path); ok {
				out = append(out, x)
			}
		}
		return out, len(out) > 0
	}
	return nil, false
}

// normalize converts typed values (structs, typed maps and slices) to the
// generic shape encoding/json produces, keeping numbers exact.
func normalize(v any) any {
	switch v.(type) {
	case nil, map[string]any, []any, string, bool, float64, json.Number:
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if err := dec.Decode(&out); err != nil {
		return v
	}
	return out
}

// ProjectTableFields keeps requested dot paths as column names.
func ProjectTableFields(data any, fields []string) any {
	keys := splitFields(fields)
	if len(keys) == 0 {
		return data
	}
	return mapItems(data, tableProjection(keys))
}

func tableProjection(keys []string) func(any) any {
	paths := make([][]string, len(keys))
	for i, key := range keys {
		paths[i] = strings.Split(key, ".")
	}
	return func(item any) any {
		if _, ok := item.(map[string]any); !ok || len(keys) == 0 {
			return item
		}
		row := make(map[string]any, len(keys))
		for i, path := range paths {
			if v, ok := lookup(item, path); ok {
				row[keys[i]] = v
			}
		}
		return row
	}
}
