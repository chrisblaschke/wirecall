package htmlx

import (
	"strings"
	"testing"
)

func TestEntitySelection(t *testing.T) {
	doc := Parse([]byte(`<script type="application/ld+json">{"@graph":[
		{"@type":"Organization","name":"Publisher","url":"https://press.example/"},
		{"@type":["Thing","http://schema.org/Organization"],"name":"Lab","sameAs":["http://www.lab.example/home/?utm_medium=ref"]},
		{"@type":"Organization","name":"School","url":"https://lab.example/school"},
		{"@type":"https://schema.org/Person","name":"Rui","@id":"#rui","worksFor":{"@id":"#rui"}},
		{"@type":"Person","name":"Editor","url":"https://lab.example/home"},
		{"@type":"ProfilePage","mainEntity":{"@id":"#rui"}}
	]}</script>`), "")
	g := Entities(doc)
	for _, tc := range []struct{ target, heading, kind, want string }{
		{"https://lab.example/home", "School", "Organization", "Lab"},
		{"https://press.example/other", "Lab", "Organization", "Publisher"},
		{"https://other.example/", "School", "Organization", "School"},
		{"https://lab.example/home", "Editor", "Person", "Rui"},
	} {
		if n := g.Select(tc.target, tc.heading, tc.kind); n["name"] != tc.want {
			t.Errorf("%+v: got %v", tc, n)
		}
	}
	if g.Select("https://other.example/", "", "Organization") != nil || HasType(map[string]any{"@type": "https://other.example/Person"}, "Person") {
		t.Fatal("ambiguous entity or unrelated vocabulary accepted")
	}
	if ref := g.Nodes[3]["worksFor"]; g.ResolveRef(ref).(map[string]any)["name"] != "Rui" || len(ref.(map[string]any)) != 1 {
		t.Fatal("reference mutated or unresolved")
	}
}

func TestGraphContainerSubject(t *testing.T) {
	doc := Parse([]byte(`<script type="application/ld+json">{"mainEntity":{"@id":"#profile"},"@graph":[{"@type":"Person","name":"Writer"},{"@type":"Person","@id":"#profile","name":"Rui"}]}</script>`), "")
	if got := Entities(doc).Select("https://example.org/", "", "Person"); got["name"] != "Rui" || len(ExtractJSONLD(doc)) != 2 {
		t.Fatal(got)
	}
}

func TestFeedRawCapAndTail(t *testing.T) {
	for _, tc := range []struct{ open, item, close string }{
		{"<feed>", "entry", "</feed>"},
		{"<rss><channel>", "item", "</channel></rss>"},
	} {
		item := "<" + tc.item + "><title>over cap</title></" + tc.item + ">"
		prefix := tc.open + "<" + tc.item + "/>" + strings.Repeat(item, 500)
		raw := prefix + "<title>Late</title>" + tc.close
		f, ok := ParseFeed([]byte(raw), "", 1)
		if !ok || f.Title != "Late" || len(f.Items) != 0 {
			t.Fatal(f, ok)
		}
		for _, bad := range []string{prefix + "<" + tc.item + "><oops></" + tc.item + ">" + tc.close, raw + "garbage", raw + "<x/>"} {
			if _, ok := ParseFeed([]byte(bad), "", 1); ok {
				t.Fatal("accepted malformed tail")
			}
		}
	}
}

func TestFeedPermalinksAndBases(t *testing.T) {
	const base = "https://example.org/rss/index.xml"
	atom, ok := ParseFeed([]byte(`<feed xml:base="../"><link rel="self" href="self"/><link href="home"/>
		<entry xml:base="authors/"><link xml:base="ada/" href="profile"/></entry>
		<entry><title>Private</title><link xml:base="https://user:pw@example.org/" href="private"/></entry></feed>`), base, 10)
	if !ok || atom.Link != "https://example.org/home" || len(atom.Items) != 2 || atom.Items[0].Link != "https://example.org/authors/ada/profile" || atom.Items[1].Link != "" {
		t.Fatal(atom)
	}
	items := `<item><guid>https://example.org/a</guid><pubDate>rss</pubDate><date>rdf</date><author>A</author><creator>B</creator></item>
		<item><guid isPermaLink="true">https://example.org/b</guid></item>
		<item><guid isPermaLink="false">https://example.org/c</guid></item>
		<item><guid>/relative</guid></item><item><guid>https://me@example.org/d</guid></item>
		<item><link>/real</link><guid>https://example.org/e</guid></item>`
	for _, tc := range []struct{ xml, date, author string }{{"<rss><channel>" + items + "</channel></rss>", "rss", "A"}, {"<rdf>" + items + "</rdf>", "rdf", "B"}} {
		f, ok := ParseFeed([]byte(tc.xml), base, 10)
		if !ok || len(f.Items) != 3 || f.Items[0].Author != tc.author || f.Items[0].Published != tc.date || f.Items[0].Link != "https://example.org/a" || f.Items[1].Link != "https://example.org/b" || f.Items[2].Link != "https://example.org/real" {
			t.Fatal(f)
		}
	}
}

func TestResolveRefKeepsRicherInlineObject(t *testing.T) {
	doc := Parse([]byte(`<script type="application/ld+json">{"@graph":[
		{"@id":"https://example.org/#logo"},
		{"@type":"Organization","name":"Acme","logo":{"@id":"https://example.org/#logo","@type":"ImageObject","url":"https://example.org/logo.png"}}
	]}</script>`), "")
	g := Entities(doc)
	org := g.Select("https://example.org", "Acme", "Organization")
	resolved, ok := g.ResolveRef(org["logo"]).(map[string]any)
	if !ok || resolved["url"] != "https://example.org/logo.png" {
		t.Fatalf("expected richer inline logo to be preserved, got %#v", resolved)
	}
}
