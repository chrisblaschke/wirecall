package htmlx

import (
	"bytes"
	"html"
	"regexp"
	"slices"
	"strings"
)

const maxDepth = 128

var (
	voidTags  = set("area base br col embed hr img input link meta param source track wbr")
	rawText   = set("script style textarea title")
	blockTags = set("address article aside blockquote br dd div dl dt fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hr li main nav ol p pre section table td th tr ul")
	// closedBy lists open tags implicitly closed when a given tag starts.
	closedBy = map[string][]string{
		"p": {"p"}, "li": {"li"}, "dt": {"dt", "dd"}, "dd": {"dt", "dd"}, "tr": {"tr", "td", "th"},
		"td": {"td", "th"}, "th": {"td", "th"}, "option": {"option"}, "a": {"a"}, "thead": {"thead"}, "tbody": {"thead", "tbody"}, "tfoot": {"thead", "tbody"},
		"div": {"p"}, "ul": {"p"}, "ol": {"p"}, "table": {"p"}, "pre": {"p"}, "blockquote": {"p"}, "section": {"p"}, "header": {"p"}, "footer": {"p"},
	}
)

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

var charsetPattern = regexp.MustCompile(`(?i)charset\s*=\s*['"]?([\w-]+)`)

func decode(data []byte, charset string) string {
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		return strings.ToValidUTF8(string(data[3:]), "\uFFFD")
	}
	cs := strings.ToLower(strings.TrimSpace(charset))
	if m := charsetPattern.FindStringSubmatch(cs); m != nil {
		cs = m[1]
	} else if cs == "" || strings.Contains(cs, "/") {
		if m := charsetPattern.FindSubmatch(data[:min(len(data), 1024)]); m != nil {
			cs = strings.ToLower(string(m[1]))
		}
	}
	switch cs {
	case "windows-1252", "iso-8859-1", "latin1", "latin-1", "cp1252", "us-ascii", "ascii":
		r := make([]rune, len(data))
		for i, b := range data {
			r[i] = rune(b)
			if b >= 0x80 && b < 0xa0 {
				r[i] = cp1252[b-0x80]
			}
		}
		return string(r)
	}
	return strings.ToValidUTF8(string(data), "\uFFFD")
}

var cp1252 = [32]rune{'€', '\u0081', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u008d', 'Ž', '\u008f',
	'\u0090', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u009d', 'ž', 'Ÿ'}

func parse(s string) *Node {
	doc := &Node{Type: DocumentNode}
	stack := []*Node{doc}
	top := func() *Node { return stack[len(stack)-1] }
	add := func(n *Node) {
		p := top()
		n.Parent = p
		p.Children = append(p.Children, n)
	}
	text := func(t string) {
		if t == "" {
			return
		}
		add(&Node{Type: TextNode, Data: html.UnescapeString(t)})
	}
	for tokens := 0; len(s) > 0 && tokens < 250000; tokens++ {
		lt := strings.IndexByte(s, '<')
		if lt < 0 {
			text(s)
			break
		}
		text(s[:lt])
		s = s[lt:]
		switch {
		case strings.HasPrefix(s, "<!--"):
			end := strings.Index(s[4:], "-->")
			if end < 0 {
				add(&Node{Type: CommentNode, Data: s[4:]})
				s = ""
			} else {
				add(&Node{Type: CommentNode, Data: s[4 : 4+end]})
				s = s[4+end+3:]
			}
		case strings.HasPrefix(s, "<!") || strings.HasPrefix(s, "<?"):
			end := strings.IndexByte(s, '>')
			if end < 0 {
				end = len(s) - 1
			}
			if len(s) > 9 && strings.EqualFold(s[2:9], "doctype") {
				add(&Node{Type: DoctypeNode, Data: strings.TrimSpace(s[9:end])})
			}
			s = s[end+1:]
		case strings.HasPrefix(s, "</"):
			end := strings.IndexByte(s, '>')
			if end < 0 {
				s = ""
				break
			}
			name := strings.ToLower(strings.TrimSpace(s[2:end]))
			s = s[end+1:]
			for i := len(stack) - 1; i > 0; i-- {
				if stack[i].Tag == name {
					stack = stack[:i]
					break
				}
			}
		default:
			if len(s) < 2 || !isLetter(s[1]) {
				text("<")
				s = s[1:]
				break
			}
			n, rest, selfClose := parseTag(s[1:])
			s = rest
			stack = implicitClose(stack, n.Tag)
			add(n)
			if rawText[n.Tag] {
				end := indexFold(s, "</"+n.Tag)
				if end < 0 {
					end = len(s)
				}
				content := s[:end]
				if n.Tag == "title" || n.Tag == "textarea" {
					content = html.UnescapeString(content)
				}
				if content != "" {
					n.Children = append(n.Children, &Node{Type: TextNode, Data: content, Parent: n})
				}
				s = s[end:]
				if gt := strings.IndexByte(s, '>'); gt >= 0 {
					s = s[gt+1:]
				}
				continue
			}
			if !selfClose && !voidTags[n.Tag] && len(stack) < maxDepth {
				stack = append(stack, n)
			}
		}
	}
	return doc
}

func isLetter(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }

func indexFold(s, sub string) int {
	// Case folding the whole input can change UTF-8 byte offsets.
	for i := 0; i+len(sub) <= len(s); {
		off := strings.IndexByte(s[i:], '<')
		if off < 0 {
			break
		}
		i += off
		end := i + len(sub)
		if end <= len(s) && strings.EqualFold(s[i:end], sub) && (end == len(s) || strings.ContainsRune(" \r\n\t/>", rune(s[end]))) {
			return i
		}
		i++
	}
	return -1
}

// parseTag reads "name attr=v ...>" and returns the element and the rest.
func parseTag(s string) (*Node, string, bool) {
	i := 0
	for i < len(s) && !strings.ContainsRune(" \t\r\n/>", rune(s[i])) {
		i++
	}
	n := &Node{Type: ElementNode, Tag: strings.ToLower(s[:i])}
	selfClose := false
	for i < len(s) {
		for i < len(s) && strings.ContainsRune(" \t\r\n", rune(s[i])) {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '>' {
			return n, s[i+1:], selfClose
		}
		if s[i] == '/' {
			selfClose = true
			i++
			continue
		}
		start := i
		for i < len(s) && !strings.ContainsRune(" \t\r\n/>=", rune(s[i])) {
			i++
		}
		key := strings.ToLower(s[start:i])
		val := ""
		for i < len(s) && space(s[i]) {
			i++
		}
		if i < len(s) && s[i] == '=' {
			i++
			for i < len(s) && space(s[i]) {
				i++
			}
			if i < len(s) && (s[i] == '"' || s[i] == '\'') {
				q := s[i]
				end := strings.IndexByte(s[i+1:], q)
				if end < 0 {
					end = len(s) - i - 1
				}
				val = s[i+1 : i+1+end]
				i = min(len(s), i+end+2)
			} else {
				vs := i
				for i < len(s) && !strings.ContainsRune(" \t\r\n>", rune(s[i])) {
					i++
				}
				val = s[vs:i]
			}
		}
		if key != "" && len(n.Attrs) < 256 && !slices.ContainsFunc(n.Attrs, func(a Attribute) bool { return a.Key == key }) {
			n.Attrs = append(n.Attrs, Attribute{Key: key, Val: html.UnescapeString(val)})
		}
		selfClose = false
	}
	return n, "", selfClose
}

func space(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' }

func implicitClose(stack []*Node, tag string) []*Node {
	if tag == "body" || blockTags[tag] {
		for i := len(stack) - 1; i > 0; i-- {
			if stack[i].Tag == "head" {
				return stack[:i]
			}
		}
	}
	closes := closedBy[tag]
	if len(tag) == 2 && tag[0] == 'h' && tag[1] >= '1' && tag[1] <= '6' {
		closes = []string{"p", "h1", "h2", "h3", "h4", "h5", "h6"}
	}
	if len(closes) == 0 && blockTags[tag] && tag != "br" {
		closes = []string{"p"}
	}
	if len(closes) == 0 {
		return stack
	}
	for i := len(stack) - 1; i > 0; i-- {
		t := stack[i].Tag
		if slices.Contains(closes, t) {
			stack = stack[:i]
			if tag != "tr" || t == "tr" {
				break
			}
		}
		if t == "table" || t == "ul" || t == "ol" || t == "dl" || t == "select" {
			break
		}
	}
	return stack
}
