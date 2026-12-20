package output

import (
	"cmp"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

type SearchRow struct {
	OperationID, ProviderID, Name, Summary, Category, Method string
	Required                                                 bool
}

func RowFor(p contracts.ProviderSpec, op contracts.OperationSpec) SearchRow {
	return SearchRow{op.ID, p.ID, op.Name, op.Summary, cmp.Or(op.Category, p.Category), op.Method, p.Auth.Required()}
}

// Prefer an example, then a default, then the first enum value or a typed
// placeholder. Never include a sensitive value in a suggested command.
func placeholder(p contracts.ParamSpec) any {
	switch {
	case p.Sensitive:
		return "<" + p.Name + ">"
	case p.Example != nil:
		return p.Example
	case p.Default != nil:
		return p.Default
	case len(p.Enum) > 0:
		return p.Enum[0]
	}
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
		args = make(map[string]any)
		for _, p := range op.Params {
			if p.Required {
				args[p.Name] = placeholder(p)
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
