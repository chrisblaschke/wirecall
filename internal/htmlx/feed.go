package htmlx

import (
	"bytes"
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
	switch mime {
	case "application/rss+xml", "application/atom+xml", "application/rdf+xml", "text/xml", "application/xml":
		return true
	}
	if strings.HasSuffix(mime, "+xml") && mime != "application/xhtml+xml" {
		return true
	}
	if mime != "" {
		return false
	}
	prefix := strings.ToLower(string(bytes.TrimSpace(data[:min(len(data), 1024)])))
	prefix = strings.TrimPrefix(prefix, "\xef\xbb\xbf")
	return strings.HasPrefix(prefix, "<?xml") ||
		strings.HasPrefix(prefix, "<rss") ||
		strings.HasPrefix(prefix, "<feed") ||
		strings.HasPrefix(prefix, "<rdf:rdf")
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

	var root xml.StartElement
	for {
		tok, err := dec.Token()
		if err != nil {
			return Feed{}, false
		}
		if se, ok := tok.(xml.StartElement); ok {
			root = se
			break
		}
	}

	local := strings.ToLower(root.Name.Local)
	switch local {
	case "rss":
		return parseRSS2(dec, root, base, maxItems)
	case "feed":
		return parseAtom(dec, root, base, maxItems)
	case "rdf":
		return parseRDF(dec, root, base, maxItems)
	default:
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

type rss2Doc struct {
	Channel rss2Channel `xml:"channel"`
}

type rss2Channel struct {
	Title         string     `xml:"title"`
	Description   string     `xml:"description"`
	Link          string     `xml:"link"`
	PubDate       string     `xml:"pubDate"`
	LastBuildDate string     `xml:"lastBuildDate"`
	Items         []rss2Item `xml:"item"`
}

type rss2Item struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
	Encoded     string `xml:"encoded"`
	PubDate     string `xml:"pubDate"`
	DCDate      string `xml:"date"`
	Author      string `xml:"author"`
	Creator     string `xml:"creator"`
}

func parseRSS2(dec *xml.Decoder, start xml.StartElement, base *url.URL, maxItems int) (Feed, bool) {
	var doc rss2Doc
	if err := dec.DecodeElement(&doc, &start); err != nil {
		return Feed{}, false
	}
	ch := doc.Channel
	f := Feed{
		Format:      "rss",
		Title:       cleanFeedText(ch.Title),
		Description: cleanFeedHTML(ch.Description),
		Link:        resolve(base, ch.Link),
		Published:   cleanFeedText(firstNonEmpty(ch.PubDate, ch.LastBuildDate)),
	}
	limit := min(len(ch.Items), maxItems)
	f.Items = make([]FeedItem, 0, limit)
	for _, it := range ch.Items[:limit] {
		item := FeedItem{
			Title:     cleanFeedText(it.Title),
			Link:      resolve(base, it.Link),
			Published: cleanFeedText(firstNonEmpty(it.PubDate, it.DCDate)),
			Author:    cleanFeedText(firstNonEmpty(it.Author, it.Creator)),
			Summary:   cleanFeedHTML(firstNonEmpty(it.Description, it.Encoded)),
		}
		if item.Title == "" && item.Link == "" && item.Summary == "" {
			continue
		}
		f.Items = append(f.Items, item)
	}
	if f.Title == "" && f.Description == "" && len(f.Items) == 0 {
		return Feed{}, false
	}
	return f, true
}

type atomDoc struct {
	Title     atomText    `xml:"title"`
	Subtitle  atomText    `xml:"subtitle"`
	Links     []atomLink  `xml:"link"`
	Updated   string      `xml:"updated"`
	Published string      `xml:"published"`
	Entries   []atomEntry `xml:"entry"`
}

type atomEntry struct {
	Title     atomText   `xml:"title"`
	Links     []atomLink `xml:"link"`
	Published string     `xml:"published"`
	Updated   string     `xml:"updated"`
	Author    struct {
		Name string `xml:"name"`
	} `xml:"author"`
	Summary atomText `xml:"summary"`
	Content atomText `xml:"content"`
}

type atomLink struct {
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
		return cleanFeedHTML(firstNonEmpty(t.Text, t.Inner))
	}
}

func pickAtomLink(base *url.URL, links []atomLink) string {
	var fallback string
	for _, l := range links {
		href := resolve(base, l.Href)
		if href == "" {
			continue
		}
		rel := strings.ToLower(strings.TrimSpace(l.Rel))
		if rel == "" || rel == "alternate" {
			return href
		}
		if fallback == "" && rel != "self" {
			fallback = href
		}
	}
	if fallback != "" {
		return fallback
	}
	for _, l := range links {
		if href := resolve(base, l.Href); href != "" {
			return href
		}
	}
	return ""
}

func parseAtom(dec *xml.Decoder, start xml.StartElement, base *url.URL, maxItems int) (Feed, bool) {
	var doc atomDoc
	if err := dec.DecodeElement(&doc, &start); err != nil {
		return Feed{}, false
	}
	f := Feed{
		Format:      "atom",
		Title:       cleanFeedText(doc.Title.cleaned()),
		Description: doc.Subtitle.cleaned(),
		Link:        pickAtomLink(base, doc.Links),
		Published:   cleanFeedText(firstNonEmpty(doc.Updated, doc.Published)),
	}
	limit := min(len(doc.Entries), maxItems)
	f.Items = make([]FeedItem, 0, limit)
	for _, en := range doc.Entries[:limit] {
		item := FeedItem{
			Title:     cleanFeedText(en.Title.cleaned()),
			Link:      pickAtomLink(base, en.Links),
			Published: cleanFeedText(firstNonEmpty(en.Published, en.Updated)),
			Author:    cleanFeedText(en.Author.Name),
			Summary:   firstNonEmpty(en.Summary.cleaned(), en.Content.cleaned()),
		}
		if item.Title == "" && item.Link == "" && item.Summary == "" {
			continue
		}
		f.Items = append(f.Items, item)
	}
	if f.Title == "" && f.Description == "" && len(f.Items) == 0 {
		return Feed{}, false
	}
	return f, true
}

type rdfDoc struct {
	Channel struct {
		Title       string `xml:"title"`
		Description string `xml:"description"`
		Link        string `xml:"link"`
		Date        string `xml:"date"`
	} `xml:"channel"`
	Items []rss2Item `xml:"item"`
}

func parseRDF(dec *xml.Decoder, start xml.StartElement, base *url.URL, maxItems int) (Feed, bool) {
	var doc rdfDoc
	if err := dec.DecodeElement(&doc, &start); err != nil {
		return Feed{}, false
	}
	f := Feed{
		Format:      "rdf",
		Title:       cleanFeedText(doc.Channel.Title),
		Description: cleanFeedHTML(doc.Channel.Description),
		Link:        resolve(base, doc.Channel.Link),
		Published:   cleanFeedText(doc.Channel.Date),
	}
	limit := min(len(doc.Items), maxItems)
	f.Items = make([]FeedItem, 0, limit)
	for _, it := range doc.Items[:limit] {
		item := FeedItem{
			Title:     cleanFeedText(it.Title),
			Link:      resolve(base, it.Link),
			Published: cleanFeedText(firstNonEmpty(it.DCDate, it.PubDate)),
			Author:    cleanFeedText(firstNonEmpty(it.Creator, it.Author)),
			Summary:   cleanFeedHTML(firstNonEmpty(it.Description, it.Encoded)),
		}
		if item.Title == "" && item.Link == "" && item.Summary == "" {
			continue
		}
		f.Items = append(f.Items, item)
	}
	if f.Title == "" && f.Description == "" && len(f.Items) == 0 {
		return Feed{}, false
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
		return collapse(CleanText(doc.Text()))
	}
	return collapse(CleanText(s))
}

// Markdown renders the feed as a structured Markdown summary.
func (f Feed) Markdown() string {
	var b strings.Builder
	if f.Title != "" {
		b.WriteString("# ")
		b.WriteString(f.Title)
		b.WriteString("\n\n")
	}
	if f.Description != "" {
		b.WriteString(f.Description)
		b.WriteString("\n\n")
	}
	for _, it := range f.Items {
		title := firstNonEmpty(it.Title, it.Link, "Untitled")
		b.WriteString("- ")
		if it.Link != "" && safeURL(it.Link) {
			b.WriteByte('[')
			b.WriteString(strings.ReplaceAll(title, "]", "\\]"))
			b.WriteString("](")
			b.WriteString(escapeDest.Replace(it.Link))
			b.WriteByte(')')
		} else {
			b.WriteString(title)
		}
		if it.Published != "" {
			b.WriteString(" (")
			b.WriteString(it.Published)
			b.WriteByte(')')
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

// Text renders the feed as structured plain text.
func (f Feed) Text() string {
	var b strings.Builder
	if f.Title != "" {
		b.WriteString(f.Title)
		b.WriteString("\n\n")
	}
	if f.Description != "" {
		b.WriteString(f.Description)
		b.WriteString("\n\n")
	}
	for _, it := range f.Items {
		title := firstNonEmpty(it.Title, it.Link, "Untitled")
		b.WriteString("- ")
		b.WriteString(title)
		if it.Published != "" {
			b.WriteString(" (")
			b.WriteString(it.Published)
			b.WriteByte(')')
		}
		if it.Link != "" && it.Link != title {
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
	if f.Title != "" {
		b.WriteString("<h1>")
		b.WriteString(html.EscapeString(f.Title))
		b.WriteString("</h1>")
	}
	if f.Description != "" {
		b.WriteString("<p>")
		b.WriteString(html.EscapeString(f.Description))
		b.WriteString("</p>")
	}
	if len(f.Items) > 0 {
		b.WriteString("<ul>")
		for _, it := range f.Items {
			b.WriteString("<li>")
			title := firstNonEmpty(it.Title, it.Link, "Untitled")
			if it.Link != "" && safeURL(it.Link) {
				b.WriteString(`<a href="`)
				b.WriteString(html.EscapeString(it.Link))
				b.WriteString(`">`)
				b.WriteString(html.EscapeString(title))
				b.WriteString("</a>")
			} else {
				b.WriteString(html.EscapeString(title))
			}
			if it.Published != "" {
				b.WriteString(" <time>")
				b.WriteString(html.EscapeString(it.Published))
				b.WriteString("</time>")
			}
			if it.Summary != "" {
				b.WriteString("<p>")
				b.WriteString(html.EscapeString(it.Summary))
				b.WriteString("</p>")
			}
			b.WriteString("</li>")
		}
		b.WriteString("</ul>")
	}
	return b.String()
}
