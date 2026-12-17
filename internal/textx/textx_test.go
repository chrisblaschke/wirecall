package textx

import (
	"encoding/base64"
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestCanonicalAndUnwrap(t *testing.T) {
	const dest = "https://x.example/A%2FB?q=c"
	for _, s := range []string{
		"https://web.archive.org/web/20210101id_/" + dest,
		"https://www.bing.com/ck/a?u=a1" + base64.RawURLEncoding.EncodeToString([]byte(dest)),
		"//duckduckgo.com/l/?uddg=https%3A%2F%2Fx.example%2FA%252FB%3Fq%3Dc",
	} {
		if got := Unwrap(s); got != dest {
			t.Errorf("%s -> %s", s, got)
		}
	}
	if got := CanonicalURL("HTTPS://X.EXAMPLE:443/A%2FB?gclid=a&utm_campaign=x&q=c&FBCLID=b#frag"); got != dest {
		t.Fatal(got)
	}
	if CanonicalURL("https://user@host.example/") != "" || CanonicalURL("file:/tmp") != "" {
		t.Fatal("nonpublic URL")
	}
	if URLKey("https://www.x.example/a/") != URLKey("http://x.example/a") {
		t.Fatal("comparison key")
	}
	if got := Unwrap("https://notduckduckgo.com/?uddg=https://x.example"); got != "https://notduckduckgo.com/?uddg=https://x.example" {
		t.Fatal(got)
	}
}
func TestFusion(t *testing.T) {
	const x = "https://x.example/a"
	hits := Fuse("", []contracts.SearchHit{{URL: x, Engine: "bing"}, {URL: x, Engine: "bing"}}, []contracts.SearchHit{{URL: x + "?gclid=abc", Engine: "ddg"}}, []contracts.SearchHit{{URL: x, Engine: "wikipedia"}})
	if len(hits) != 1 || len(hits[0].Engines) != 3 || math.Abs(hits[0].Score-2.0/61) > 1e-8 {
		t.Fatalf("%+v", hits)
	}
	ranked := Fuse("Ada Lovelace", []contracts.SearchHit{
		{URL: "https://search.example/search?q=Ada+Lovelace", Title: "Ada Lovelace", Engine: "bing"},
		{URL: "https://x.example/other", Title: "Other", Engine: "bing"},
		{URL: "https://ada.example/bio", Title: "Ada Lovelace", Engine: "bing"},
	})
	if ranked[0].URL != "https://ada.example/bio" || ranked[2].Title != "Ada Lovelace" || ranked[0].Rank != 1 {
		t.Fatalf("%+v", ranked)
	}
}
func TestExcerpt(t *testing.T) {
	body := strings.Repeat("history and notes\n", 90) + "Ada Lovelace | London | 1815\n" + strings.Repeat("other facts\n", 90)
	got := Excerpt(body, "Ada Lovelace London", 400)
	if !strings.Contains(got, "1815") || utf8.RuneCountInString(got) > 400 {
		t.Fatal(got)
	}
	short := Excerpt(strings.Repeat("other ", 30)+"Hong Kong", "Hong Kong", 24)
	if !strings.Contains(short, "Hong Kong") {
		t.Errorf("missed short excerpt %q", short)
	}
	if Clip("ça中文", 3) != "ça中" {
		t.Fatal("bad clipping")
	}
}
func TestRobots(t *testing.T) {
	r := ParseRobots(`User-Agent: *
 Disallow: /
 User-agent: one
 User-agent: WIRECALL
 Disallow: /admin
 Allow: /admin/public # yes
 Disallow: /*.pdf$
 Disallow: /café
 User-agent: wirecall
 Disallow: /x%2Fy
 Disallow: /foo
 Allow: /foo
 Sitemap: https://x.example/map.xml`, "wirecall")
	if len(r.Sitemaps) != 1 {
		t.Fatal(r)
	}
	for path, want := range map[string]bool{"/": true, "/admin": false, "/admin/public": true, "https://x.example/abc/a.pdf": false, "/page.pdf?x=1": true, "/caf%C3%A9": false, "/%61dmin": false, "/x/y": true, "/x%2fy": false, "/foo": true} {
		if got := r.Allowed(path); got != want {
			t.Errorf("%s got %v", path, got)
		}
	}
}
func TestFusionPrefersWebResultToTangentialEncyclopediaHits(t *testing.T) {
	const docs = "https://go.dev/ref/mem"
	hits := Fuse("Go memory model", []contracts.SearchHit{
		{URL: "https://en.wikipedia.org/wiki/Memory_model", Title: "Memory model", Snippet: "Go memory model", Engine: "wikipedia"},
		{URL: "https://en.wikipedia.org/wiki/Go", Title: "Go", Snippet: "Go memory model", Engine: "wikipedia"},
	}, []contracts.SearchHit{{URL: docs, Title: "The Go Memory Model", Engine: "bing"}})
	if len(hits) != 3 || hits[0].URL != docs || hits[0].Score > 1.0/61+.004 {
		t.Fatalf("%+v", hits)
	}
}
