package htmlx

import (
	"bytes"
	"cmp"
	"encoding/xml"
	"html"
	"io"
	"net/url"
	"strings"
)

const (
	maxFeedBytes   = 4 << 20
	defaultMaxItem = 200
)

// Feed is a parsed RSS 2.0, RSS 1.0/RDF, or Atom syndication feed.
type Feed struct {
	Format      string     `json:"format"` // rss, rdf, atom
	Title       string     `json:"title,omitempty"`
	Description string     `json:"description,omitempty"`
	Link        string     `json:"link,omitempty"`
	Published   string     `json:"published,omitempty"`
	Items       []FeedItem `json:"items,omitempty"`
}

// FeedItem is one entry from an RSS or Atom feed.
type FeedItem struct {
	Title     string `json:"title,omitempty"`
	Link      string `json:"link,omitempty"`
	Published string `json:"published,omitempty"`
	Author    string `json:"author,omitempty"`
	Summary   string `json:"summary,omitempty"`
}

// LooksLikeFeed reports whether the MIME type or leading XML bytes indicate an
// RSS 2.0, RSS 1.0/RDF, or Atom feed candidate.
func LooksLikeFeed(mime string, data []byte) bool {
	mime = strings.ToLower(strings.TrimSpace(mime))
	if mime != "" {
		return mime == "text/xml" || mime == "application/xml" ||
			strings.HasSuffix(mime, "+xml") && mime != "application/xhtml+xml"
	}
	prefix := strings.ToLower(string(bytes.TrimSpace(data[:min(len(data), 1024)])))
	prefix = strings.TrimPrefix(prefix, "\xef\xbb\xbf")
	return strings.HasPrefix(prefix, "<?xml") ||
		strings.HasPrefix(prefix, "<rss") ||
		strings.HasPrefix(prefix, "<feed") ||
		strings.HasPrefix(prefix, "<rdf:rdf")
}

// HasFeedRoot reports whether data starts with an RSS, RDF, or Atom root
// element, tolerating non-UTF-8 XML declarations via feedCharsetReader.
func HasFeedRoot(data []byte) bool {
	if len(data) == 0 || len(data) > maxFeedBytes {
		return false
	}
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(data) == 0 || data[0] != '<' {
		return false
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = feedCharsetReader
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if root, ok := tok.(xml.StartElement); ok {
			name := strings.ToLower(root.Name.Local)
			return name == "rss" || name == "rdf" || name == "feed"
		}
	}
}

// ParseFeed parses RSS 2.0 (<rss>), RSS 1.0/RDF (<rdf:RDF>), or Atom (<feed>)
// XML into a structured Feed. Non-feed XML and malformed XML return ok=false
// so callers can fall back cleanly.
func ParseFeed(data []byte, baseURL string, maxItems int) (Feed, bool) {
	if len(data) == 0 || len(data) > maxFeedBytes {
		return Feed{}, false
	}
	if maxItems <= 0 {
		maxItems = defaultMaxItem
	}
	base, _ := url.Parse(baseURL)
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = feedCharsetReader

	var f Feed
	for {
		tok, err := dec.Token()
		if err != nil {
			return Feed{}, false
		}
		root, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch format := strings.ToLower(root.Name.Local); format {
		case "rss", "rdf":
			f, ok = parseRSS(dec, root, base, maxItems, format)
		case "feed":
			f, ok = parseAtom(dec, root, base, maxItems)
		default:
			return Feed{}, false
		}
		if !ok || (f.Title == "" && f.Description == "" && len(f.Items) == 0) {
			return Feed{}, false
		}
		break
	}
	// DecodeElement stops at the closing tag. Reject a second root or garbage.
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return f, true
		}
		if err != nil {
			return Feed{}, false
		}
		switch t := tok.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 {
				continue
			}
		}
		return Feed{}, false
	}
}

func feedCharsetReader(charset string, input io.Reader) (io.Reader, error) {
	raw, err := io.ReadAll(io.LimitReader(input, maxFeedBytes))
	if err != nil {
		return nil, err
	}
	return strings.NewReader(decode(raw, charset)), nil
}

// Count raw entries (even empty ones) without materializing the tail.
type entries[T any] struct {
	limit int
	items []T
}

func (e *entries[T]) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	if len(e.items) >= e.limit {
		return d.Skip()
	}
	var item T
	if err := d.DecodeElement(&item, &start); err != nil {
		return err
	}
	e.items = append(e.items, item)
	return nil
}

type rssItem struct {
	Title string `xml:"title"`
	Link  string `xml:"link"`
	GUID  struct {
		Permalink *string `xml:"isPermaLink,attr"`
		Value     string  `xml:",chardata"`
	} `xml:"guid"`
	Description string `xml:"description"`
	Encoded     string `xml:"encoded"`
	PubDate     string `xml:"pubDate"`
	DCDate      string `xml:"date"`
	Author      string `xml:"author"`
	Creator     string `xml:"creator"`
}

func parseRSS(dec *xml.Decoder, start xml.StartElement, base *url.URL, limit int, format string) (Feed, bool) {
	var doc struct {
		Channel struct {
			Title         string           `xml:"title"`
			Description   string           `xml:"description"`
			Link          string           `xml:"link"`
			PubDate       string           `xml:"pubDate"`
			LastBuildDate string           `xml:"lastBuildDate"`
			Date          string           `xml:"date"`
			Items         entries[rssItem] `xml:"item"`
		} `xml:"channel"`
		Items entries[rssItem] `xml:"item"`
	}
	ch := &doc.Channel
	items := &ch.Items
	if format == "rdf" {
		items = &doc.Items
	}
	items.limit = limit
	if err := dec.DecodeElement(&doc, &start); err != nil {
		return Feed{}, false
	}
	date := cmp.Or(ch.PubDate, ch.LastBuildDate)
	if format == "rdf" {
		date = ch.Date
	}
	f := Feed{
		Format:      format,
		Title:       cleanFeedText(ch.Title),
		Description: cleanFeedHTML(ch.Description),
		Link:        feedLink(base, ch.Link),
		Published:   cleanFeedText(date),
		Items:       make([]FeedItem, 0, len(items.items)),
	}
	for _, it := range items.items {
		if format == "rdf" {
			it.PubDate, it.DCDate = it.DCDate, it.PubDate
			it.Author, it.Creator = it.Creator, it.Author
		}
		link := feedLink(base, it.Link)
		if strings.TrimSpace(it.Link) == "" && (it.GUID.Permalink == nil || strings.EqualFold(*it.GUID.Permalink, "true")) {
			link = feedLink(nil, it.GUID.Value)
		}
		f.add(FeedItem{
			Title:     cleanFeedText(it.Title),
			Link:      link,
			Published: cleanFeedText(cmp.Or(it.PubDate, it.DCDate)),
			Author:    cleanFeedText(cmp.Or(it.Author, it.Creator)),
			Summary:   cleanFeedHTML(cmp.Or(it.Description, it.Encoded)),
		})
	}
	return f, true
}

func (f *Feed) add(item FeedItem) {
	if item.Title != "" || item.Link != "" || item.Summary != "" {
		f.Items = append(f.Items, item)
	}
}

func feedLink(base *url.URL, href string) string {
	if u := resolveURL(base, href); u != nil && u.Hostname() != "" && u.User == nil && (u.Scheme == "https" || u.Scheme == "http") {
		return u.String()
	}
	return ""
}

type atomMeta struct {
	Base      string     `xml:"http://www.w3.org/XML/1998/namespace base,attr"`
	Title     atomText   `xml:"title"`
	Links     []atomLink `xml:"link"`
	Published string     `xml:"published"`
	Updated   string     `xml:"updated"`
}

type atomDoc struct {
	atomMeta
	Subtitle atomText           `xml:"subtitle"`
	Entries  entries[atomEntry] `xml:"entry"`
}

type atomEntry struct {
	atomMeta
	Author  string   `xml:"author>name"`
	Summary atomText `xml:"summary"`
	Content atomText `xml:"content"`
}

type atomLink struct {
	Base string `xml:"http://www.w3.org/XML/1998/namespace base,attr"`
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
}

type atomText struct {
	Type  string `xml:"type,attr"`
	Inner string `xml:",innerxml"`
	Text  string `xml:",chardata"`
}

func (t atomText) cleaned() string {
	switch strings.ToLower(strings.TrimSpace(t.Type)) {
	case "xhtml":
		return cleanFeedHTML(t.Inner)
	case "html":
		return cleanFeedHTML(t.Text)
	default:
		return cleanFeedHTML(cmp.Or(t.Text, t.Inner))
	}
}

func atomBase(parent *url.URL, raw string) *url.URL {
	if raw == "" {
		return parent
	}
	return resolveURL(parent, raw)
}

func pickAtomLink(base *url.URL, links []atomLink) string {
	var fallback, self string
	for _, l := range links {
		href := feedLink(atomBase(base, l.Base), l.Href)
		if href == "" {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(l.Rel)) {
		case "", "alternate":
			return href
		case "self":
			self = cmp.Or(self, href)
		default:
			fallback = cmp.Or(fallback, href)
		}
	}
	return cmp.Or(fallback, self)
}

func parseAtom(dec *xml.Decoder, start xml.StartElement, base *url.URL, maxItems int) (Feed, bool) {
	var doc atomDoc
	doc.Entries.limit = maxItems
	if err := dec.DecodeElement(&doc, &start); err != nil {
		return Feed{}, false
	}
	base = atomBase(base, doc.Base)
	f := Feed{
		Format:      "atom",
		Title:       cleanFeedText(doc.Title.cleaned()),
		Description: doc.Subtitle.cleaned(),
		Link:        pickAtomLink(base, doc.Links),
		Published:   cleanFeedText(cmp.Or(doc.Updated, doc.Published)),
		Items:       make([]FeedItem, 0, len(doc.Entries.items)),
	}
	for _, en := range doc.Entries.items {
		f.add(FeedItem{
			Title:     cleanFeedText(en.Title.cleaned()),
			Link:      pickAtomLink(atomBase(base, en.Base), en.Links),
			Published: cleanFeedText(cmp.Or(en.Published, en.Updated)),
			Author:    cleanFeedText(en.Author),
			Summary:   cmp.Or(en.Summary.cleaned(), en.Content.cleaned()),
		})
	}
	return f, true
}

func cleanFeedText(s string) string {
	return collapse(CleanText(s))
}

func cleanFeedHTML(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "<") && strings.Contains(s, ">") {
		doc := Parse([]byte(s), "utf-8")
		Sanitize(doc)
		s = doc.Text()
	}
	return cleanFeedText(s)
}

// Markdown renders the feed as a structured Markdown summary.
func (f Feed) Markdown() string { return f.render(true) }

// Text renders the feed as structured plain text.
func (f Feed) Text() string { return f.render(false) }

func (f Feed) render(markdown bool) string {
	var b strings.Builder
	if f.Title != "" {
		if markdown {
			b.WriteString("# ")
		}
		b.WriteString(f.Title)
		b.WriteString("\n\n")
	}
	if f.Description != "" {
		b.WriteString(f.Description)
		b.WriteString("\n\n")
	}
	for _, it := range f.Items {
		title := cmp.Or(it.Title, it.Link, "Untitled")
		b.WriteString("- ")
		if markdown && safeURL(it.Link) {
			b.WriteString(markdownLink("", title, it.Link))
		} else {
			b.WriteString(title)
		}
		if it.Published != "" {
			b.WriteString(" (")
			b.WriteString(it.Published)
			b.WriteByte(')')
		}
		if !markdown && it.Link != "" && it.Link != title {
			b.WriteString(" - ")
			b.WriteString(it.Link)
		}
		b.WriteByte('\n')
		if it.Summary != "" {
			b.WriteString("  ")
			b.WriteString(it.Summary)
			b.WriteByte('\n')
		}
	}
	return strings.TrimSpace(b.String())
}

// HTML renders the feed as a safe structural HTML summary.
func (f Feed) HTML() string {
	var b strings.Builder
	element := func(open, text, close string) {
		if text != "" {
			b.WriteString(open)
			b.WriteString(html.EscapeString(text))
			b.WriteString(close)
		}
	}
	element("<h1>", f.Title, "</h1>")
	element("<p>", f.Description, "</p>")
	if len(f.Items) > 0 {
		b.WriteString("<ul>")
		for _, it := range f.Items {
			b.WriteString("<li>")
			title := cmp.Or(it.Title, it.Link, "Untitled")
			if it.Link != "" && safeURL(it.Link) {
				b.WriteString(`<a href="`)
				b.WriteString(html.EscapeString(it.Link))
				b.WriteString(`">`)
				b.WriteString(html.EscapeString(title))
				b.WriteString("</a>")
			} else {
				b.WriteString(html.EscapeString(title))
			}
			element(" <time>", it.Published, "</time>")
			element("<p>", it.Summary, "</p>")
			b.WriteString("</li>")
		}
		b.WriteString("</ul>")
	}
	return b.String()
}
