package htmlx

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type test struct{ key, op, val string }
type compound struct {
	tag   string
	nth   int
	attrs []test
	child bool
}

// Quoted values may contain whitespace, commas, and combinators.
var attrPattern = regexp.MustCompile(`^\[\s*([\w:.-]+)\s*(?:([~*^$]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\s\]]+)))?\s*\]`)
var nthPattern = regexp.MustCompile(`^:nth-child\(\s*([0-9]+)\s*\)`)

func parseSelector(s string) [][]compound {
	s = strings.TrimSpace(s)
	var groups [][]compound
	for len(s) > 0 {
		var chain []compound
		for {
			c := compound{}
			if strings.HasPrefix(s, ">") {
				if len(chain) == 0 {
					return nil
				}
				c.child = true
				s = strings.TrimSpace(s[1:])
			}
			start := len(s)
			c.tag, s = ident(s)
			c.tag = strings.ToLower(c.tag)
			if c.tag == "" {
				s = strings.TrimPrefix(s, "*")
			}
			for len(s) > 0 && !space(s[0]) && s[0] != ',' && s[0] != '>' {
				switch s[0] {
				case '.', '#':
					t := test{key: "class", op: "~="}
					if s[0] == '#' {
						t.key = "id"
						t.op = "="
					}
					t.val, s = ident(s[1:])
					if t.val == "" {
						return nil
					}
					c.attrs = append(c.attrs, t)
				case '[':
					m := attrPattern.FindStringSubmatch(s)
					if m == nil {
						return nil
					}
					c.attrs = append(c.attrs, test{strings.ToLower(m[1]), m[2], m[3] + m[4] + m[5]})
					s = s[len(m[0]):]
				case ':':
					if strings.HasPrefix(s, ":first-child") {
						c.nth = 1
						s = s[len(":first-child"):]
					} else {
						m := nthPattern.FindStringSubmatch(s)
						if m == nil {
							return nil
						}
						c.nth, _ = strconv.Atoi(m[1])
						if c.nth < 1 {
							return nil
						}
						s = s[len(m[0]):]
					}
				default:
					return nil
				}
			}
			if len(s) == start || len(chain) == 64 {
				return nil
			}
			chain = append(chain, c)
			s = strings.TrimSpace(s)
			if s == "" {
				break
			}
			if s[0] == ',' {
				s = strings.TrimSpace(s[1:])
				if s == "" {
					return nil
				}
				break
			}
		}
		groups = append(groups, chain)
	}
	return groups
}

func ident(s string) (string, string) {
	i := 0
	for i < len(s) && (isLetter(s[i]) || s[i] >= '0' && s[i] <= '9' || s[i] == '-' || s[i] == '_' || s[i] >= 128) {
		i++
	}
	return s[:i], s[i:]
}

func (c compound) matches(n *Node, index int) bool {
	if c.tag != "" && c.tag != n.Tag || c.nth != 0 && c.nth != index {
		return false
	}
	for _, t := range c.attrs {
		v, ok := n.Attr(t.key)
		if !ok {
			return false
		}
		switch t.op {
		case "=":
			ok = v == t.val
		case "~=":
			ok = slices.Contains(strings.Fields(v), t.val)
		case "^=":
			ok = t.val != "" && strings.HasPrefix(v, t.val)
		case "$=":
			ok = t.val != "" && strings.HasSuffix(v, t.val)
		case "*=":
			ok = t.val != "" && strings.Contains(v, t.val)
		}
		if !ok {
			return false
		}
	}
	return true
}

// Track matching prefixes per level. Descendants inherit all ancestor
// matches; children inherit only the immediately preceding level.
func (n *Node) selectNodes(s string, first bool) []*Node {
	if n == nil {
		return nil
	}
	groups := parseSelector(s)
	if len(groups) == 0 {
		return nil
	}
	type state struct{ parent, ancestors uint64 }
	levels := [][]state{make([]state, len(groups))}
	var out []*Node
	var visit func(*Node, int, int) bool
	visit = func(node *Node, index, depth int) bool {
		if depth+1 == len(levels) {
			levels = append(levels, make([]state, len(groups)))
		}
		matched := false
		for g, chain := range groups {
			prev := levels[depth][g]
			var mask uint64
			if node.Type == ElementNode {
				for j, c := range chain {
					eligible := prev.ancestors
					if c.child {
						eligible = prev.parent
					}
					if (j == 0 || eligible&(uint64(1)<<(j-1)) != 0) && c.matches(node, index) {
						mask |= 1 << j
					}
				}
			}
			matched = matched || mask&(uint64(1)<<(len(chain)-1)) != 0
			levels[depth+1][g] = state{mask, mask | prev.ancestors}
		}
		if matched && node != n {
			out = append(out, node)
			if first {
				return true
			}
		}
		i := 0
		for _, child := range node.Children {
			if child.Type == ElementNode {
				i++
				if visit(child, i, depth+1) {
					return true
				}
			}
		}
		return false
	}
	visit(n, 1, 0)
	return out
}
