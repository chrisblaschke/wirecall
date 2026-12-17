package output

import (
	"slices"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

type SearchRow struct {
	OperationID, ProviderID, Name, Summary, Category, Method string
	Required                                                 bool
}

func RowFor(p contracts.ProviderSpec, op contracts.OperationSpec) SearchRow {
	return SearchRow{op.ID, p.ID, op.Name, op.Summary, firstNonEmpty(op.Category, p.Category), op.Method, p.Auth.Required()}
}

// InputTemplate returns a starting JSON input: example, then default, then
// first enum value, then a typed placeholder. Sensitive values are always
// placeholders so the template never carries a secret.
func InputTemplate(op contracts.OperationSpec) map[string]any {
	t := make(map[string]any, len(op.Params))
	for _, p := range op.Params {
		switch {
		case p.Sensitive:
			t[p.Name] = "<" + p.Name + ">"
		case p.Example != nil:
			t[p.Name] = p.Example
		case p.Default != nil:
			t[p.Name] = p.Default
		case len(p.Enum) > 0:
			t[p.Name] = p.Enum[0]
		default:
			t[p.Name] = placeholder(p)
		}
	}
	return t
}

func placeholder(p contracts.ParamSpec) any {
	switch p.Type {
	case "integer", "number":
		return 0
	case "boolean":
		return false
	case "array":
		return []any{}
	case "object":
		return map[string]any{}
	}
	return "<" + p.Name + ">"
}

// ExampleCommand returns a copyable command. A connector's own example wins;
// otherwise the input uses the first example's args or the required params.
func ExampleCommand(op contracts.OperationSpec) string {
	for _, ex := range op.Examples {
		if ex.CLI != "" {
			return ex.CLI
		}
	}
	var args map[string]any
	if len(op.Examples) > 0 && len(op.Examples[0].Args) > 0 {
		args = op.Examples[0].Args
	} else {
		tmpl := InputTemplate(op)
		args = make(map[string]any)
		for _, p := range op.Params {
			if p.Required {
				args[p.Name] = tmpl[p.Name]
			}
		}
	}
	cmd := "wirecall api run " + op.ID
	if len(args) > 0 {
		cmd += " --input " + shellQuote(compactJSON(args))
	}
	return cmd
}

// shellQuote wraps s in single quotes for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
