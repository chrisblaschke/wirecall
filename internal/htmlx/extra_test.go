package htmlx

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMalformedMarkupAndSelectors(t *testing.T) {
	doc := Parse([]byte(`<body><section id="x"><ul class = 'menu'><li> first <em>value<li data-key = "a, b > c">second<li>third</ul><p><b>A<div>B</div>
 <script>const str = "İ</scripture>";</SCRIPT><span>after</span></section>`), "")
	for css, want := range map[string]string{
		"#x > ul.menu > li:first-child": "first value",
		"body li:nth-child(3)":          "third",
		`[data-key = 'a, b > c']`:       "second",
		"li:nth-child(0)":               "",
		"p div":                         "",
		"script":                        `const str = "İ</scripture>";`,
		"span":                          "after",
	} {
		if got := doc.First(css).Text(); got != want {
			t.Errorf("%s: %q, want %q", css, got, want)
		}
	}
	if n := len(doc.Find("li,li:first-child,li:nth-child(2)")); n != 3 {
		t.Fatalf("duplicates: %d", n)
	}
	nested := Parse([]byte(strings.Repeat("<div>", 20000)+"text"), "")
	depth := 0
	for n := nested; n != nil && len(n.Children) > 0; n = n.Children[0] {
		depth++
	}
	if depth > maxDepth+1 {
		t.Fatal("unbounded nesting")
	}
	if !utf8.ValidString(Parse([]byte("<p>\xff"), "utf-8").Text()) {
		t.Fatal("invalid UTF-8")
	}
	if got := Parse([]byte("<p>\x93a\x94"), "text/html; charset=Windows-1252").Text(); got != "“a”" {
		t.Fatal(got)
	}
}
func TestIdentityMetadataAndJSONBounds(t *testing.T) {
	doc := Parse([]byte(`<meta name=twitter:title content="From card"><meta property="article:published_time" content=2025-01-01><meta name=author content="Ada"><link rel="shortcut icon" href=/ico><link rel=me href=/ada><a rel="me nofollow" href="https://other.example/">profile</a>`), "")
	meta := ExtractMeta(doc, "https://x.example/")
	if meta.Title != "From card" || meta.Published != "2025-01-01" || meta.Author != "Ada" || meta.Favicon != "https://x.example/ico" || meta.Other["me"] != "https://x.example/ada https://other.example/" {
		t.Fatalf("%+v", meta)
	}
	raw := strings.Repeat("[", 200) + "0" + strings.Repeat("]", 200)
	doc = Parse([]byte(`<script type="application/ld+json">`+raw+`</script><script type="application/ld+json; charset=utf-8">[{"@graph":[{"name":"a"}]}]</script>`), "")
	if ld := ExtractJSONLD(doc); len(ld) != 1 || ld[0]["name"] != "a" {
		t.Fatal(ld)
	}
	if _, ok := ExtractScriptJSON([]byte("ytInitialData="+raw), "ytInitialData"); ok {
		t.Fatal("excessive depth")
	}
	if got, ok := ExtractScriptJSON([]byte(`window["ytInitialPlayerResponse"]={"x":"}"};`), "ytInitialPlayerResponse"); !ok || string(got) != `{"x":"}"}` {
		t.Fatal(string(got))
	}
}
func TestReadableContent(t *testing.T) {
	text := strings.Repeat("word ", 55)
	for _, tc := range []struct {
		main    string
		outside bool
	}{{text, false}, {"short", true}, {"<a href='/'>" + text + "</a>", true}} {
		doc := Parse([]byte("<body>outside<main>"+tc.main+"</main></body>"), "")
		if strings.Contains(ToMarkdown(doc), "outside") != tc.outside {
			t.Errorf("content selection: %s", ToMarkdown(doc))
		}
	}
	doc := Parse([]byte("<nav>junk</nav><div id=cookie-banner>junk</div><span style='display: \tnone'>junk</span><footer>junk</footer><table><tr><th>A<th>B<tr><td>C<td>D</table><blockquote><p>quoted</p></blockquote><a href='JaVaScRiPt:alert(1)'>safe</a>"), "")
	Sanitize(doc)
	md := ToMarkdown(doc)
	if strings.Contains(md, "junk") || strings.Contains(md, "alert") || !strings.Contains(md, "| A | B |\n| --- | --- |\n| C | D |") || !strings.Contains(md, "> quoted") {
		t.Fatal(md)
	}
}
