package htmlx

import (
	"cmp"
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chrisblaschke/wirecall/internal/textx"
)

// ToMarkdown favors substantive, low-link-density main content. For short
// stubs and link directories, retain the context from the rest of the page.
func ToMarkdown(doc *Node) string {
	if doc == nil {
		return ""
	}
	root := cmp.Or(doc.First("body"), doc)
	for _, sel := range []string{"main", "article", "[role=main]"} {
		candidate := root.First(sel)
		total := utf8.RuneCountInString(candidate.Text())
		if total >= 200 && !linkHeavy(candidate, total*3/10) {
			root = candidate
			break
		}
	}
	var w mdWriter
	w.node(root)
	return strings.TrimSpace(w.b.String()) + "\n"
}

// Stop as soon as link text exceeds the main-content budget.
func linkHeavy(n *Node, remaining int) bool {
	var visit func(*Node) bool
	visit = func(n *Node) bool {
		for _, c := range n.Children {
			if c.Tag == "a" {
				remaining -= utf8.RuneCountInString(c.Text())
			}
			if remaining < 0 || visit(c) {
				return true
			}
		}
		return false
	}
	return visit(n)
}

type mdWriter struct {
	b        strings.Builder
	pending  int // -1 for an inline space, otherwise the desired line break count
	lists    []int
	firstRow bool
}

func (w *mdWriter) write(t string) {
	if t == "" {
		return
	}
	if w.b.Len() > 0 {
		switch w.pending {
		case -1:
			w.b.WriteByte(' ')
		case 1:
			w.b.WriteByte('\n')
		case 2:
			w.b.WriteString("\n\n")
		}
	}
	w.pending = 0
	w.b.WriteString(t)
}
func (w *mdWriter) block(text string) {
	w.pending = 2
	w.write(text)
	w.pending = 2
}

func (w *mdWriter) children(n *Node) {
	for _, c := range n.Children {
		w.node(c)
	}
}
func (w *mdWriter) node(n *Node) {
	switch n.Type {
	case DocumentNode:
		w.children(n)
		return
	case TextNode:
		if r, _ := utf8.DecodeRuneInString(n.Data); unicode.IsSpace(r) && w.pending == 0 {
			w.pending = -1
		}
		first := true
		for field := range strings.FieldsSeq(n.Data) {
			if !first {
				w.pending = -1
			}
			w.write(field)
			first = false
		}
		if r, _ := utf8.DecodeLastRuneInString(n.Data); unicode.IsSpace(r) && w.pending == 0 {
			w.pending = -1
		}
		return
	case ElementNode:
	default:
		return
	}
	if w.preSkip(n) {
		return
	}
	switch n.Tag {
	case "br":
		w.pending = max(1, w.pending)
	case "h1", "h2", "h3", "h4", "h5", "h6":
		w.block(strings.Repeat("#", int(n.Tag[1]-'0')) + " " + n.Text())
	case "hr":
		w.block("---")
	case "ul", "ol":
		var count int
		if n.Tag == "ol" {
			count = 1
		}
		w.lists = append(w.lists, count)
		if len(w.lists) == 1 {
			w.pending = 2
		}
		w.children(n)
		w.lists = w.lists[:len(w.lists)-1]
		if len(w.lists) == 0 {
			w.pending = 2
		}
	case "li":
		i := len(w.lists) - 1
		prefix := "- "
		if i >= 0 && w.lists[i] > 0 {
			prefix = strconv.Itoa(w.lists[i]) + ". "
			w.lists[i]++
		}
		w.pending = max(1, w.pending)
		w.write(strings.Repeat("  ", max(i, 0)) + prefix)
		w.children(n)
		w.pending = 1
	case "table":
		w.pending = 2
		w.firstRow = true
		w.children(n)
		w.pending = 2
	case "tr":
		w.pending = max(w.pending, 1)
		var cells []string
		for _, c := range n.Children {
			if c.Tag == "td" || c.Tag == "th" {
				var cell mdWriter
				cell.children(c)
				cells = append(cells, strings.ReplaceAll(collapse(cell.b.String()), "|", "\\|"))
			}
		}
		if len(cells) > 0 {
			w.write("| " + strings.Join(cells, " | ") + " |")
			if w.firstRow {
				w.firstRow = false
				w.pending = 1
				w.write("|" + strings.Repeat(" --- |", len(cells)))
			}
		}
		w.pending = 1
	case "pre":
		var code strings.Builder
		n.walk(func(c *Node) bool {
			if c.Type == TextNode {
				code.WriteString(c.Data)
			}
			return !w.preSkip(c)
		})
		width, run := 3, 0
		for _, r := range code.String() {
			if r == '`' {
				run++
				width = max(width, run+1)
			} else {
				run = 0
			}
		}
		fence := strings.Repeat("`", width)
		w.block(fence + "\n" + strings.Trim(code.String(), "\n") + "\n" + fence)
	case "blockquote":
		var q mdWriter
		q.children(n)
		w.block("> " + strings.ReplaceAll(q.b.String(), "\n", "\n> "))
	case "code", "strong", "b", "em", "i":
		mark := "_"
		if n.Tag == "code" {
			mark = "`"
		} else if n.Tag == "b" || n.Tag == "strong" {
			mark = "**"
		}
		if t := n.Text(); t != "" {
			w.write(mark + t + mark)
		}
	case "a", "img":
		key, label, prefix := "href", n.Text(), ""
		if n.Tag == "img" {
			key = "src"
			label, _ = n.Attr("alt")
			prefix = "!"
		}
		dest, _ := n.Attr(key)
		if safeURL(dest) {
			w.write(markdownLink(prefix, label, dest))
		} else {
			w.write(label)
		}
	default:
		block := blockTags[n.Tag] && !(n.Tag == "p" && n.Parent != nil && n.Parent.Tag == "li")
		if block {
			w.pending = 2
		}
		w.children(n)
		if block {
			w.pending = 2
		}
	}
}

func (w *mdWriter) preSkip(n *Node) bool {
	return n.Tag == "head" || n.Tag == "title" || drop(n, &SanitizeStats{}, false)
}

var escapeDest = strings.NewReplacer(" ", "%20", "(", "%28", ")", "%29")

func markdownLink(prefix, label, dest string) string {
	return prefix + "[" + strings.ReplaceAll(label, "]", "\\]") + "](" + escapeDest.Replace(dest) + ")"
}

func safeURL(s string) bool {
	if s == "" {
		return false
	}
	u, err := url.Parse(strings.TrimSpace(s))
	return err == nil && u.User == nil && (u.Scheme == "" || u.Scheme == "https" || u.Scheme == "http" || u.Scheme == "mailto")
}

var allowedTags = textx.WordSet("a b i strong em code pre blockquote h1 h2 h3 h4 h5 h6 p div span article section main header figure figcaption img br hr ul ol li dl dt dd table thead tbody tfoot tr th td time")

// HTML emits a limited structural subset, not the original executable markup.
func HTML(doc *Node) string {
	var b strings.Builder
	var emit func(*Node)
	emit = func(n *Node) {
		if n.Type == TextNode {
			b.WriteString(html.EscapeString(n.Data))
			return
		}
		if n.Tag == "head" || drop(n, &SanitizeStats{}, false) {
			return
		}
		if allowedTags[n.Tag] {
			b.WriteString("<" + n.Tag)
			for _, a := range n.Attrs {
				switch a.Key {
				case "href", "src":
					if !safeURL(a.Val) {
						continue
					}
				case "title", "alt", "datetime", "class", "id", "rel":
				default:
					continue
				}
				b.WriteString(" " + a.Key + "=\"" + html.EscapeString(a.Val) + "\"")
			}
			b.WriteByte('>')
		}
		for _, c := range n.Children {
			emit(c)
		}
		if allowedTags[n.Tag] && !voidTags[n.Tag] {
			b.WriteString("</" + n.Tag + ">")
		}
	}
	if doc != nil {
		emit(doc)
	}
	return b.String()
}
