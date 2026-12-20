// Package htmlx is wirecall's dependency-free HTML toolkit: a tolerant parser,
// a CSS selector subset, metadata/JSON-LD/link extraction, Markdown
// conversion and a sanitizer for agent-bound text.
package htmlx

import (
	"cmp"
	"net/url"
	"slices"
	"strings"
)

// NodeType identifies a Node's kind.
type NodeType uint8

const (
	DocumentNode NodeType = iota
	ElementNode
	TextNode
	CommentNode
	DoctypeNode
)

// Attribute is one element attribute. Key is lowercase; Val is unescaped.
type Attribute struct {
	Key string
	Val string
}

// Node is an element, text, comment or doctype in the parsed tree. Tag is the
// lowercase element name; Data holds text, comment or doctype content.
type Node struct {
	Type     NodeType
	Tag      string
	Attrs    []Attribute
	Data     string
	Parent   *Node
	Children []*Node
}

// PageMeta is the document-level metadata. URL fields are absolute.
type PageMeta struct {
	Title       string            `json:"title,omitempty"`
	Description string            `json:"description,omitempty"`
	Canonical   string            `json:"canonical,omitempty"`
	Lang        string            `json:"lang,omitempty"`
	Charset     string            `json:"charset,omitempty"`
	Robots      string            `json:"robots,omitempty"`
	Author      string            `json:"author,omitempty"`
	Keywords    string            `json:"keywords,omitempty"`
	Published   string            `json:"published,omitempty"`
	Modified    string            `json:"modified,omitempty"`
	Image       string            `json:"image,omitempty"`
	SiteName    string            `json:"site_name,omitempty"`
	Type        string            `json:"type,omitempty"`
	Favicon     string            `json:"favicon,omitempty"`
	Feeds       []string          `json:"feeds,omitempty"`
	Hreflang    map[string]string `json:"hreflang,omitempty"`
	OpenGraph   map[string]string `json:"open_graph,omitempty"` // og:* without the prefix
	Twitter     map[string]string `json:"twitter,omitempty"`    // twitter:* without the prefix
	Other       map[string]string `json:"other,omitempty"`      // remaining meta name/property -> content
}

// Link is one http(s) hyperlink, resolved against the base URL.
type Link struct {
	URL      string `json:"url"`
	Text     string `json:"text,omitempty"`
	Rel      string `json:"rel,omitempty"`
	Internal bool   `json:"internal"`
	NoFollow bool   `json:"nofollow,omitempty"`
}

// SanitizeStats counts what Sanitize removed.
type SanitizeStats struct {
	Scripts   int `json:"scripts,omitempty"`
	Styles    int `json:"styles,omitempty"`
	Templates int `json:"templates,omitempty"`
	Comments  int `json:"comments,omitempty"`
	Hidden    int `json:"hidden,omitempty"`
	BidiChars int `json:"bidi_chars,omitempty"` // bidi controls and zero-width characters
}

// Map returns the non-zero counts, for contracts.Page.Removed.
func (s SanitizeStats) Map() map[string]int {
	m := map[string]int{}
	for k, v := range map[string]int{"scripts": s.Scripts, "styles": s.Styles, "templates": s.Templates, "comments": s.Comments, "hidden": s.Hidden, "bidi_chars": s.BidiChars} {
		if v > 0 {
			m[k] = v
		}
	}
	return m
}

// Parse builds a tree from HTML bytes. charset comes from the Content-Type
// header ("" sniffs <meta charset>); UTF-8 and windows-1252/latin-1 are
// decoded, anything else is treated as UTF-8 with invalid bytes replaced.
// Parse never fails and never panics; depth is bounded.
func Parse(data []byte, charset string) *Node {
	return parse(decode(data, charset))
}

// Find returns descendants matching a selector: tag, *, .class, #id, [attr],
// [attr=v], [attr*=v], [attr^=v], [attr$=v], [attr~=v], compounds of those,
// :first-child, :nth-child(n), descendants, children (>) and groups (,).
// Unsupported syntax matches nothing.
func (n *Node) Find(selector string) []*Node {
	return n.selectNodes(selector, false)
}

// First returns the first match of selector, or nil.
func (n *Node) First(selector string) *Node {
	if all := n.selectNodes(selector, true); len(all) > 0 {
		return all[0]
	}
	return nil
}

// Attr returns an attribute value by case-insensitive name.
func (n *Node) Attr(name string) (string, bool) {
	if n == nil {
		return "", false
	}
	name = strings.ToLower(name)
	for _, a := range n.Attrs {
		if a.Key == name {
			return a.Val, true
		}
	}
	return "", false
}

// Text returns the visible text below n with whitespace collapsed. For a
// script, style or textarea element it returns the raw content unchanged;
// such elements are skipped when they are descendants.
func (n *Node) Text() string {
	if n == nil {
		return ""
	}
	if n.Type == TextNode {
		return collapse(n.Data)
	}
	if n.Type == ElementNode && rawText[n.Tag] {
		var b strings.Builder
		for _, c := range n.Children {
			b.WriteString(c.Data)
		}
		return b.String()
	}
	var b strings.Builder
	n.walk(func(c *Node) bool {
		if c != n && c.Type == ElementNode && (rawText[c.Tag] && c.Tag != "title" || c.Tag == "template") {
			return false
		}
		if c.Type == TextNode {
			writeFields(&b, c.Data)
		}
		return true
	})
	return b.String()
}

// ExtractMeta reads <title>, <html lang>, <meta>, <link rel=canonical|icon|
// alternate> and OpenGraph/Twitter tags. pageURL resolves relative URLs.
func ExtractMeta(doc *Node, pageURL string) PageMeta {
	m := PageMeta{OpenGraph: map[string]string{}, Twitter: map[string]string{}, Other: map[string]string{}, Hreflang: map[string]string{}}
	base := baseURLOf(doc, pageURL)
	if t := doc.First("title"); t != nil {
		m.Title = collapse(t.Text())
	}
	if h := doc.First("html"); h != nil {
		m.Lang, _ = h.Attr("lang")
	}
	for _, meta := range doc.Find("meta") {
		if cs, ok := meta.Attr("charset"); ok {
			m.Charset = strings.ToLower(cs)
			continue
		}
		key, _ := meta.Attr("property")
		if key == "" {
			key, _ = meta.Attr("name")
		}
		if key == "" {
			key, _ = meta.Attr("itemprop")
		}
		key = strings.ToLower(strings.TrimSpace(key))
		content, _ := meta.Attr("content")
		content = strings.TrimSpace(content)
		if key == "" || content == "" {
			continue
		}
		switch {
		case key == "description":
			m.Description = content
		case key == "robots":
			m.Robots = content
		case key == "author" || key == "article:author":
			m.Author = content
		case key == "keywords":
			m.Keywords = content
		case key == "article:published_time" || key == "datepublished" || key == "date" || key == "pubdate":
			m.Published = content
		case key == "article:modified_time" || key == "datemodified":
			m.Modified = content
		case strings.HasPrefix(key, "og:"):
			m.OpenGraph[key[3:]] = content
		case strings.HasPrefix(key, "twitter:"):
			m.Twitter[key[8:]] = content
		default:
			m.Other[key] = content
		}
	}
	m.Description = cmp.Or(m.Description, m.OpenGraph["description"], m.Twitter["description"])
	m.Title = cmp.Or(m.Title, m.OpenGraph["title"], m.Twitter["title"])
	if m.Published == "" {
		m.Published, _ = doc.First("time[datetime]").Attr("datetime")
	}
	if me := RelMe(doc, pageURL); len(me) > 0 {
		m.Other["me"] = strings.Join(me, " ")
	}
	m.Image = resolve(base, cmp.Or(m.OpenGraph["image"], m.Twitter["image"]))
	m.SiteName, m.Type = m.OpenGraph["site_name"], m.OpenGraph["type"]
	for _, l := range doc.Find("link[href]") {
		rel, _ := l.Attr("rel")
		href, _ := l.Attr("href")
		rels := strings.Fields(strings.ToLower(rel))
		switch {
		case slices.Contains(rels, "canonical"):
			m.Canonical = resolve(base, href)
		case slices.Contains(rels, "icon") || slices.Contains(rels, "apple-touch-icon"):
			if m.Favicon == "" {
				m.Favicon = resolve(base, href)
			}
		case slices.Contains(rels, "alternate"):
			typ, _ := l.Attr("type")
			if lang, ok := l.Attr("hreflang"); ok {
				m.Hreflang[lang] = resolve(base, href)
			} else if strings.Contains(typ, "rss") || strings.Contains(typ, "atom") {
				m.Feeds = append(m.Feeds, resolve(base, href))
			}
		}
	}
	return m
}

// RelMe returns resolved identity links in document order.
func RelMe(doc *Node, pageURL string) []string {
	base := baseURLOf(doc, pageURL)
	var out []string
	for _, n := range doc.Find("link[rel],a[rel]") {
		rel, _ := n.Attr("rel")
		if !slices.Contains(strings.Fields(strings.ToLower(rel)), "me") {
			continue
		}
		href, _ := n.Attr("href")
		if u := resolveURL(base, href); u != nil && (u.Scheme == "https" || u.Scheme == "http") && u.User == nil {
			out = append(out, u.String())
		}
	}
	return out
}

// ExtractLinks returns unique http(s) links from <a href>, resolved against
// <base href> or baseURL. Internal means the same host ignoring "www.".
func ExtractLinks(doc *Node, baseURL string) []Link {
	base := baseURLOf(doc, baseURL)
	var host string
	if u, err := url.Parse(baseURL); err == nil {
		host = strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	}
	seen := map[string]bool{}
	var out []Link
	for _, a := range doc.Find("a[href]") {
		href, _ := a.Attr("href")
		abs := resolveURL(base, href)
		if abs == nil || (abs.Scheme != "http" && abs.Scheme != "https") || abs.Host == "" || abs.User != nil {
			continue
		}
		abs.Fragment = ""
		s := abs.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		rel, _ := a.Attr("rel")
		out = append(out, Link{
			URL: s, Text: CleanText(a.Text()), Rel: CleanText(rel),
			Internal: strings.TrimPrefix(strings.ToLower(abs.Hostname()), "www.") == host,
			NoFollow: slices.Contains(strings.Fields(strings.ToLower(rel)), "nofollow"),
		})
	}
	return out
}

// CleanText strips formatting controls from plain, agent-bound text.
func CleanText(s string) string { return new(SanitizeStats).clean(s) }

func (s *SanitizeStats) clean(v string) string {
	return strings.Map(func(r rune) rune {
		if invisible(r) {
			s.BidiChars++
			return -1
		}
		return r
	}, v)
}

// Sanitize removes script, style, template, noscript, comments and hidden
// or aria-hidden subtrees, and strips bidi controls and zero-width
// characters from text. It mutates doc in place.
func Sanitize(doc *Node) SanitizeStats { return sanitize(doc, false) }

// SanitizeKeepFooter retains visible footer contact information while
// applying the same hidden-content and character filters as Sanitize.
func SanitizeKeepFooter(doc *Node) SanitizeStats { return sanitize(doc, true) }

func sanitize(doc *Node, keepFooter bool) SanitizeStats {
	var s SanitizeStats
	var visit func(n *Node)
	visit = func(n *Node) {
		kept := n.Children[:0]
		for _, c := range n.Children {
			if drop(c, &s, keepFooter) {
				c.Parent = nil
				continue
			}
			if c.Type == TextNode {
				c.Data = s.clean(c.Data)
			}
			for i, a := range c.Attrs {
				c.Attrs[i].Val = s.clean(a.Val)
			}
			visit(c)
			kept = append(kept, c)
		}
		clear(n.Children[len(kept):])
		n.Children = kept
	}
	if doc != nil {
		visit(doc)
	}
	return s
}

func (n *Node) walk(f func(*Node) bool) {
	if !f(n) {
		return
	}
	for _, c := range n.Children {
		c.walk(f)
	}
}

func writeFields(b *strings.Builder, s string) {
	for field := range strings.FieldsSeq(s) {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(field)
	}
}

func collapse(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	writeFields(&b, s)
	return b.String()
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func baseURLOf(doc *Node, pageURL string) *url.URL {
	base, _ := url.Parse(pageURL)
	return doc.BaseURL(base)
}

// BaseURL resolves the document's first base href against the page URL.
func (doc *Node) BaseURL(base *url.URL) *url.URL {
	if b := doc.First("base[href]"); b != nil {
		href, _ := b.Attr("href")
		if u := resolveURL(base, href); u != nil {
			base = u
		}
	}
	return base
}

func resolveURL(base *url.URL, href string) *url.URL {
	href = strings.TrimSpace(href)
	if href == "" {
		return nil
	}
	ref, err := url.Parse(href)
	if err != nil {
		return nil
	}
	if base == nil {
		return ref
	}
	return base.ResolveReference(ref)
}

func resolve(base *url.URL, href string) string {
	if u := resolveURL(base, href); u != nil && (u.Scheme == "http" || u.Scheme == "https") && u.User == nil {
		return u.String()
	}
	return ""
}

func invisible(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return true // bidi controls
	case r >= 0x200B && r <= 0x200D, r >= 0x2060 && r <= 0x2064, r == 0xFEFF, r == 0x00AD:
		return true // zero-width and soft hyphen
	}
	return false
}

func drop(n *Node, s *SanitizeStats, keepFooter bool) bool {
	switch n.Type {
	case CommentNode:
		s.Comments++
		return true
	case ElementNode:
		switch n.Tag {
		case "script", "noscript":
			s.Scripts++
			return true
		case "style":
			s.Styles++
			return true
		case "template":
			s.Templates++
			return true
		}
		if boilerplate(n, keepFooter) {
			s.Hidden++
			return true
		}
		if _, ok := n.Attr("hidden"); ok {
			s.Hidden++
			return true
		}
		if v, _ := n.Attr("aria-hidden"); strings.EqualFold(strings.TrimSpace(v), "true") {
			s.Hidden++
			return true
		}
		if st, ok := n.Attr("style"); ok && strings.Contains(strings.Join(strings.Fields(strings.ToLower(st)), ""), "display:none") {
			s.Hidden++
			return true
		}
	}
	return false
}

func boilerplate(n *Node, keepFooter bool) bool {
	if n.Tag == "nav" || !keepFooter && n.Tag == "footer" {
		return true
	}
	role, _ := n.Attr("role")
	if role == "navigation" || !keepFooter && role == "contentinfo" {
		return true
	}
	id, _ := n.Attr("id")
	cl, _ := n.Attr("class")
	for s := range strings.FieldsSeq(strings.ToLower(id + " " + cl)) {
		switch s {
		case "footer", "site-footer":
			if !keepFooter {
				return true
			}
		case "nav", "navbar", "navigation", "onetrust-banner-sdk", "cookie", "cookies":
			return true
		}
		if strings.Contains(s, "cookie") && (strings.Contains(s, "consent") || strings.Contains(s, "banner") || strings.Contains(s, "notice") || strings.Contains(s, "popup")) {
			return true
		}
	}
	return false
}
