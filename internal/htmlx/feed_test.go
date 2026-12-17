package htmlx

import (
	"strings"
	"testing"
)

func TestParseFeedRSS2(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>Hacker News</title>
    <link>https://news.ycombinator.com/</link>
    <description>Links for the intellectually curious.</description>
    <lastBuildDate>Wed, 17 Dec 2026 12:00:00 GMT</lastBuildDate>
    <item>
      <title>Show HN: Wirecall</title>
      <link>/item?id=42</link>
      <pubDate>Wed, 17 Dec 2026 11:00:00 GMT</pubDate>
      <dc:creator>ada</dc:creator>
      <description><![CDATA[<p>A zero-dependency <b>CLI</b> &amp; MCP server.</p><script>evil()</script>]]></description>
    </item>
    <item>
      <title>Go 1.26 Released</title>
      <link>https://go.dev/blog/go1.26</link>
      <description>Performance &amp; standard library updates.</description>
    </item>
  </channel>
</rss>`

	if !LooksLikeFeed("application/rss+xml", []byte(raw)) {
		t.Fatal("expected LooksLikeFeed true")
	}
	f, ok := ParseFeed([]byte(raw), "https://news.ycombinator.com/rss", 10)
	if !ok {
		t.Fatal("ParseFeed failed")
	}
	if f.Format != "rss" || f.Title != "Hacker News" || f.Description != "Links for the intellectually curious." || f.Published != "Wed, 17 Dec 2026 12:00:00 GMT" {
		t.Fatalf("unexpected feed metadata: %+v", f)
	}
	if len(f.Items) != 2 {
		t.Fatalf("got %d items want 2", len(f.Items))
	}
	if f.Items[0].Link != "https://news.ycombinator.com/item?id=42" || f.Items[0].Author != "ada" || f.Items[0].Summary != "A zero-dependency CLI & MCP server." {
		t.Fatalf("unexpected item[0]: %+v", f.Items[0])
	}
	md := f.Markdown()
	for _, want := range []string{"# Hacker News", "[Show HN: Wirecall](https://news.ycombinator.com/item?id=42)", "A zero-dependency CLI & MCP server.", "Go 1.26 Released"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q in:\n%s", want, md)
		}
	}
	if strings.Contains(md, "evil()") || strings.Contains(md, "<p>") {
		t.Errorf("markdown leaked raw HTML/script:\n%s", md)
	}
	if txt := f.Text(); !strings.Contains(txt, "Hacker News") || !strings.Contains(txt, "https://go.dev/blog/go1.26") {
		t.Errorf("unexpected text:\n%s", txt)
	}
}

func TestParseFeedAtom(t *testing.T) {
	raw := `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>The Go Blog</title>
  <subtitle>Official Go programming language blog</subtitle>
  <link rel="self" href="https://go.dev/blog/feed.atom"/>
  <link rel="alternate" href="/blog/"/>
  <updated>2026-12-01T00:00:00Z</updated>
  <entry>
    <title>Structured Feeds</title>
    <link rel="alternate" href="/blog/feeds"/>
    <published>2026-11-30T10:00:00Z</published>
    <author><name>Gopher</name></author>
    <summary type="html">&lt;p&gt;Clean &lt;em&gt;Atom&lt;/em&gt; parsing.&lt;/p&gt;</summary>
  </entry>
</feed>`

	f, ok := ParseFeed([]byte(raw), "https://go.dev/blog/feed.atom", 10)
	if !ok {
		t.Fatal("ParseFeed Atom failed")
	}
	if f.Format != "atom" || f.Title != "The Go Blog" || f.Link != "https://go.dev/blog/" || f.Published != "2026-12-01T00:00:00Z" {
		t.Fatalf("unexpected atom feed: %+v", f)
	}
	if len(f.Items) != 1 || f.Items[0].Link != "https://go.dev/blog/feeds" || f.Items[0].Summary != "Clean Atom parsing." || f.Items[0].Author != "Gopher" {
		t.Fatalf("unexpected atom item: %+v", f.Items)
	}
}

func TestParseFeedRDF(t *testing.T) {
	raw := `<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
         xmlns="http://purl.org/rss/1.0/"
         xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel rdf:about="https://example.org/rss">
    <title>RDF Feed</title>
    <link>https://example.org/</link>
    <description>Classic RSS 1.0</description>
    <dc:date>2026-10-01</dc:date>
  </channel>
  <item rdf:about="https://example.org/post-1">
    <title>First Post</title>
    <link>https://example.org/post-1</link>
    <description>Hello from RDF</description>
    <dc:date>2026-09-30</dc:date>
  </item>
</rdf:RDF>`

	f, ok := ParseFeed([]byte(raw), "https://example.org/feed.rdf", 10)
	if !ok {
		t.Fatal("ParseFeed RDF failed")
	}
	if f.Format != "rdf" || f.Title != "RDF Feed" || len(f.Items) != 1 || f.Items[0].Title != "First Post" || f.Items[0].Published != "2026-09-30" {
		t.Fatalf("unexpected RDF feed: %+v", f)
	}
}

func TestParseFeedMalformedAndNonFeedXML(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"malformed xml", `<rss><channel><title>Broken</channel></rss>`},
		{"non-feed xml", `<?xml version="1.0"?><note><to>Ada</to><body>Hello</body></note>`},
		{"sitemap xml", `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.org/</loc></url></urlset>`},
		{"empty rss", `<rss><channel></channel></rss>`},
		{"plain html", `<!doctype html><html><body><p>Hello</p></body></html>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if f, ok := ParseFeed([]byte(tc.raw), "https://example.org/", 10); ok {
				t.Fatalf("expected failure for %s, got %+v", tc.name, f)
			}
		})
	}
}

func TestParseFeedItemCap(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<rss><channel><title>Big</title>`)
	for range 20 {
		b.WriteString(`<item><title>Item</title><link>https://example.org/i</link></item>`)
	}
	b.WriteString(`</channel></rss>`)
	f, ok := ParseFeed([]byte(b.String()), "https://example.org/rss", 5)
	if !ok || len(f.Items) != 5 {
		t.Fatalf("expected 5 capped items, got ok=%t len=%d", ok, len(f.Items))
	}
}
