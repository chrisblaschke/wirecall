package htmlx

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClassifyHTMLBoundaries(t *testing.T) {
	headers := map[string][]string{"cF-mitigated": {"challenge"}}
	body := []byte("<TITLE>Login</TITLE><script>g-recaptcha</script>")
	if m, wall := ClassifyHTML(200, headers, body); m.Provider != "cloudflare" || !wall || !DetectWalled(200, headers, body) {
		t.Fatal(m, wall)
	}
	for _, tc := range []struct {
		body            string
		status          int
		challenge, wall bool
	}{
		{"<script>CF-CHL-</script>" + strings.Repeat("İ", 1500), 200, true, false},
		{"<script>CF-CHL-</script>" + strings.Repeat("İ", 1501), 200, false, false},
		{"<title>Access Denied</title>" + strings.Repeat("A", 786), 200, true, false},
		{"<title>Access Denied</title>" + strings.Repeat("A", 787), 200, false, false},
		{"<ScRİPt>" + strings.Repeat("x", 3000) + "</ScRİPt>verify you are human", 200, true, false},
		{strings.Repeat("\xff", 501) + "<p>cf-chl-</p><TiTle>Log In</TiTle>", 200, false, true},
		{strings.Repeat("x", 1600) + "<p>sign in to continue", 0, false, true},
		{strings.Repeat("x", 1600) + "<p>sign in to continue", 200, false, false},
		{strings.Repeat("x", 2400) + "<p>sign in to continue", 403, false, false},
		{strings.Repeat("x", maxChallengeScanBytes) + "<title>Login</title>cf-chl-", 403, false, false},
	} {
		m, wall := ClassifyHTML(tc.status, nil, []byte(tc.body))
		if (m.Provider != "") != tc.challenge || wall != tc.wall {
			t.Errorf("status %d, %.42q: got %+v wall=%t", tc.status, tc.body, m, wall)
		}
	}
}

func TestSanitizeKeepFooter(t *testing.T) {
	body := []byte(`<footer class="site-footer" role="contentinfo">
		<a href="mailto:hi&#8203;@example.org">hi&#8203;@example.org</a>
		<script>fake</script><style>fake</style><noscript>fake</noscript>
		<span hidden>fake</span><div aria-hidden="true">fake</div><template>fake</template>
		<a style="display: none" href="mailto:fake">fake</a>
		</footer><footer hidden>fake</footer><div class="footer">Details</div><aside role="contentinfo">Team</aside>`)
	doc := Parse(body, "")
	stats := SanitizeKeepFooter(doc)
	if got := doc.Text(); got != "hi@example.org Details Team" || stats.BidiChars != 2 || len(doc.Find("a")) != 1 {
		t.Fatal(got, stats)
	}
	if href, _ := doc.First("a").Attr("href"); href != "mailto:hi@example.org" {
		t.Fatal(href)
	}
	doc = Parse(body, "")
	Sanitize(doc)
	if doc.Text() != "" {
		t.Fatal(doc.Text())
	}
}

func TestMarkdownSpacing(t *testing.T) {
	doc := Parse([]byte("<p>\u2003Hi\tthere <b>everyone</b>! A<i>B</i> C\n</p><ol><li>one</li><li>two</li></ol><pre> a  b\n c</pre>"), "")
	want := "Hi there **everyone**! A_B_ C\n\n1. one\n2. two\n\n```\n a  b\n c\n```\n"
	if got := ToMarkdown(doc); got != want {
		t.Fatalf("%q want %q", got, want)
	}
}

const page = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<title>Acme &amp; Co</title>
<base href="https://www.acme.example/team/">
<meta name="description" content="We build anvils">
<meta property="og:image" content="/img/logo.png">
<meta property="og:site_name" content="Acme">
<meta name="twitter:card" content="summary">
<link rel="canonical" href="https://www.acme.example/team">
<link rel="alternate" type="application/rss+xml" href="/feed.xml">
<link rel="alternate" hreflang="de" href="/de/team">
<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Acme"},{"@type":"Person","name":"Ada"}]}</script>
<script type="application/ld+json">[{"@type":"WebPage"}] </script>
<script type="application/ld+json">{broken</script>
<script>if (a < b && c > d) { x = "</div>"; }</script>
<style>p{color:red}</style>
</head><body>
<h1 id=top class="title main">Our <b>team</b></h1>
<p>Hello<p>Second para with <a href="ada">Ada</a> and <a href="https://github.com/acme" rel="nofollow me">GitHub</a>
<ul><li>one<li>two <em>bold</em></ul>
<div hidden>secret hidden text</div>
<span aria-hidden="true">icon</span>
<!-- a comment -->
<p>evil` + "\u202e" + `txt` + "\u200b" + `</p>
<a href="javascript:alert(1)">bad</a><a href="mailto:x@acme.example">mail</a><a href="ada#bio">dup</a>
<img src=/a.png alt="A">
<pre><code>x := 1
y := 2</code></pre>
</body></html>`

func TestParseAndSelect(t *testing.T) {
	doc := Parse([]byte(page), "")
	if h := doc.First("h1"); h == nil || h.Text() != "Our team" {
		t.Fatalf("h1 %v", h)
	}
	cases := []struct {
		sel  string
		want int
	}{
		{"p", 3}, {"li", 2}, {"ul > li", 2}, {"body li", 2}, {"h1.title.main", 1}, {"#top", 1}, {"h1#top b", 1},
		{"a[href]", 5}, {"a[rel~=me]", 1}, {"a[href^=https]", 1}, {`link[rel="canonical"]`, 1}, {"meta[property*=og]", 2},
		{"li, h1", 3}, {"html > li", 0}, {"div", 1}, {"nope", 0}, {"a[", 0},
	}
	for _, c := range cases {
		if got := len(doc.Find(c.sel)); got != c.want {
			t.Errorf("%q: got %d want %d", c.sel, got, c.want)
		}
	}
	if v, ok := doc.First("h1").Attr("ID"); !ok || v != "top" {
		t.Error("Attr")
	}
	if s := doc.Find("script")[3].Text(); !strings.Contains(s, `"</div>"`) || !strings.Contains(s, "a < b") {
		t.Errorf("raw script text %q", s)
	}
	var nilNode *Node
	if nilNode.Find("p") != nil || nilNode.First("p") != nil || nilNode.Text() != "" {
		t.Error("nil safety")
	}
}

func TestExtract(t *testing.T) {
	doc := Parse([]byte(page), "text/html")
	m := ExtractMeta(doc, "https://www.acme.example/team")
	if m.Title != "Acme & Co" || m.Lang != "en" || m.Description != "We build anvils" || m.Image != "https://www.acme.example/img/logo.png" ||
		m.Canonical != "https://www.acme.example/team" || m.SiteName != "Acme" || m.Twitter["card"] != "summary" || m.Charset != "utf-8" ||
		len(m.Feeds) != 1 || m.Hreflang["de"] != "https://www.acme.example/de/team" {
		t.Fatalf("meta %+v", m)
	}
	ld := ExtractJSONLD(doc)
	if len(ld) != 3 || ld[0]["@type"] != "Organization" || ld[1]["name"] != "Ada" || ld[2]["@type"] != "WebPage" {
		t.Fatalf("jsonld %v", ld)
	}
	links := ExtractLinks(doc, "https://www.acme.example/team")
	if len(links) != 2 || links[0].URL != "https://www.acme.example/team/ada" || !links[0].Internal || links[1].Internal || !links[1].NoFollow {
		t.Fatalf("links %+v", links)
	}
}

func TestSanitizeAndMarkdown(t *testing.T) {
	doc := Parse([]byte(page), "")
	ld := ExtractJSONLD(doc)
	s := Sanitize(doc)
	if s.Scripts != 4 || s.Styles != 1 || s.Comments != 1 || s.Hidden != 2 || s.BidiChars != 2 || len(ld) != 3 {
		t.Fatalf("stats %+v", s)
	}
	if s.Map()["hidden"] != 2 || len(doc.Find("script")) != 0 {
		t.Fatal("sanitize")
	}
	text := doc.First("body").Text()
	if strings.Contains(text, "secret") || strings.Contains(text, "icon") || !strings.Contains(text, "eviltxt") {
		t.Fatalf("text %q", text)
	}
	md := ToMarkdown(doc)
	for _, want := range []string{"# Our team", "[Ada](ada)", "- one", "- two _bold_", "![A](/a.png)", "```\nx := 1\ny := 2\n```"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q in:\n%s", want, md)
		}
	}
}

func TestCharsetAndScriptJSON(t *testing.T) {
	doc := Parse([]byte("<p>caf\xe9 \x93q\x94</p>"), "windows-1252")
	if got := doc.First("p").Text(); got != "café “q”" {
		t.Fatalf("cp1252 %q", got)
	}
	if got := Parse([]byte("<meta charset=iso-8859-1><p>\xe9</p>"), "").First("p").Text(); got != "é" {
		t.Fatalf("sniffed latin1 %q", got)
	}
	raw := []byte(`<script>var ytInitialData = {"a":[1,2,{"b":"}"}]};</script><script id="__NEXT_DATA__" type="application/json">{"props":1}</script>`)
	msg, ok := ExtractScriptJSON(raw, "ytInitialData")
	var v map[string]any
	if !ok || json.Unmarshal(msg, &v) != nil || v["a"] == nil {
		t.Fatalf("script json %s", msg)
	}
	if msg, ok := ExtractScriptJSON(raw, `id="__NEXT_DATA__"`); !ok || string(msg) != `{"props":1}` {
		t.Fatalf("next data %s", msg)
	}
	if _, ok := ExtractScriptJSON(raw, "missing"); ok {
		t.Fatal("missing marker")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(page))
	f.Add([]byte("<a <b c='d>e</"))
	f.Add([]byte("<!doctype"))
	f.Fuzz(func(t *testing.T, data []byte) {
		doc := Parse(data, "")
		doc.Find("a > b, .c [d]")
		ExtractMeta(doc, "https://x.example/")
		ExtractLinks(doc, "::bad")
		ExtractJSONLD(doc)
		Sanitize(doc)
		ToMarkdown(doc)
		ExtractScriptJSON(data, "<")
	})
}
