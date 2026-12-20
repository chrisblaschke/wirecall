package social

import (
	"errors"
	"slices"
	"testing"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func run(t *testing.T, f *nettest.Fake, name string, args map[string]any) c.EngineResult {
	t.Helper()
	for _, e := range Engines(nil) {
		if e.Spec().Path[1] == name {
			return e.Run(t.Context(), c.Input{Args: args}, f.Env())
		}
	}
	t.Fatal(name)
	return c.EngineResult{}
}
func TestYouTube(t *testing.T) {
	f := nettest.New().AddHTML(youtube+"/results?search_query=sqlite", `<script>var ytInitialData = {"contents":[{"videoRenderer":{"videoId":"abc","title":{"runs":[{"text":"SQL"},{"text":"ite"}]},"ownerText":{"runs":[{"text":"Library"}]},"viewCountText":{"simpleText":"1,234 views"},"publishedTimeText":{"simpleText":"last month"},"lengthText":{"simpleText":"1:30"}}}]};</script>`)
	r := run(t, f, "youtube", map[string]any{"query": "sqlite"})
	if r.Count != 1 {
		t.Fatal(r)
	}
	p := r.Items[0].(c.SocialPost)
	if p.Title != "SQLite" || p.Channel != "Library" || p.Views != 1234 || p.Duration != "1:30" || p.PublishedAt != "last month" {
		t.Fatal(p)
	}
	f.AddHTML(youtube+"/@library", `<link rel="canonical" href="https://www.youtube.com/channel/UC123">`).
		AddHTML(youtube+"/feeds/videos.xml?channel_id=UC123", `<feed xmlns:yt="urn:yt"><author><name>Library</name></author><entry><yt:videoId>abc</yt:videoId><title>SQLite</title><published>2025-01-01</published></entry></feed>`)
	r = run(t, f, "youtube", map[string]any{"channel": "@library"})
	if r.Count != 1 || r.Items[0].(c.SocialPost).URL != watch("abc") || r.Items[0].(c.SocialPost).Channel != "Library" {
		t.Fatalf("%+v %v", r, f.URLs())
	}
	f.AddJSON(youtube+"/oembed?url=https%3A%2F%2Fwww.youtube.com%2Fwatch%3Fv%3Dabc&format=json", `{"title":"SQLite","author_name":"Library"}`).
		AddHTML(watch("abc"), `<meta itemprop="duration" content="PT15M">`)
	r = run(t, f, "youtube", map[string]any{"video": "https://youtu.be/abc"})
	if r.Count != 1 || r.Partial || r.Items[0].(c.SocialPost).Duration != "PT15M" {
		t.Fatal(r)
	}
	f.AddHTML(watch("abc"), `<title>Just a moment...</title><meta itemprop="duration" content="PT90M">`)
	r = run(t, f, "youtube", map[string]any{"video": "https://youtu.be/abc"})
	if !r.OK || !r.Partial || r.Count != 1 || r.Items[0].(c.SocialPost).Title != "SQLite" || r.Items[0].(c.SocialPost).Duration != "" {
		t.Fatal(r)
	}
	f.Reset()
	r = run(t, f, "youtube", map[string]any{"video": "https://example.com/watch?v=abc"})
	if r.OK || len(f.Requests()) != 0 {
		t.Fatal(r)
	}
}
func TestNews(t *testing.T) {
	f := nettest.New().AddHTML(gnews+"/rss/search?ceid=US%3Aen&gl=US&hl=en-US&q=sqlite+when%3A24h", `<rss><channel><item><title>SQLite news - Journal</title><source>Journal</source><link>https://example.org/a</link></item><item><link>https://example.org/d</link></item></channel></rss>`).
		AddJSON(gdelt+"/api/v2/doc/doc?format=json&maxrecords=20&mode=artlist&query=sqlite&timespan=24h", `{"articles":[{"title":"SQLite news","url":"https://example.org/b"},{"title":"Duplicate URL","url":"https://example.org/a#news"},{"title":"Another article","url":"https://example.org/c","domain":"example.org"}]}`)
	r := run(t, f, "news", map[string]any{"query": "sqlite"})
	if !r.OK || r.Partial || r.Count != 3 || r.Items[0].(c.SocialPost).Channel != "Journal" || r.Items[1].(c.SocialPost).URL != "https://example.org/c" || r.Items[2].(c.SocialPost).URL != "https://example.org/d" {
		t.Fatalf("%+v %v", r, f.URLs())
	}
}
func TestRedditWarning(t *testing.T) {
	f := nettest.New().AddSearch("site:reddit.com/r/golang sqlite", c.SearchHit{URL: "https://www.reddit.com/r/golang/comments/1", Engine: "bing"}, c.SearchHit{URL: "https://example.org/x"})
	r := run(t, f, "reddit", map[string]any{"query": "sqlite", "sub": "golang"})
	if r.Count != 1 || !slices.Contains(r.Warnings, redditWarning) || len(f.Requests()) != 0 {
		t.Fatal(r)
	}
}

func TestRedditSurfacesPartialIndexWarnings(t *testing.T) {
	f := nettest.New().AddSearchReport("site:reddit.com/r/golang sqlite", c.SearchReport{
		Hits: []c.SearchHit{{Title: "SQLite in Go", URL: "https://www.reddit.com/r/golang/comments/1", Engine: "bing"}},
		Sources: []c.SourceStatus{
			{ID: "index.bing", Status: c.SourceOK, Items: 1},
			{ID: "index.ddg", Status: c.SourceBlocked, Reason: "challenge: challenge_required (HTTP 403)"},
		},
		Warnings: []string{"index.ddg: challenge: challenge_required (HTTP 403)"},
	})
	r := run(t, f, "reddit", map[string]any{"query": "sqlite", "sub": "golang"})
	if !r.OK || !r.Partial || r.Count != 1 {
		t.Fatalf("expected partial ok result, got %+v", r)
	}
	if len(r.Sources) != 2 || r.Sources[1].ID != "index.ddg" || r.Sources[1].Status != c.SourceBlocked {
		t.Fatalf("expected per-engine sources, got %+v", r.Sources)
	}
	if !slices.Contains(r.Warnings, "index.ddg: challenge: challenge_required (HTTP 403)") {
		t.Fatalf("expected ddg warning in %+v", r.Warnings)
	}
}
func TestHNAndBluesky(t *testing.T) {
	f := nettest.New().AddJSON(algolia+"/api/v1/search_by_date?query=Who+is+hiring&tags=story%2Cauthor_whoishiring", `{"hits":[{"objectID":"123","title":"Ask HN: Who is hiring? (December)"}]}`).
		AddJSON(algolia+"/api/v1/search?hitsPerPage=20&query=sqlite&tags=comment%2Cstory_123", `{"hits":[{"objectID":"5","comment_text":"<p>SQLite role</p>","author":"acme"}]}`)
	r := run(t, f, "hn", map[string]any{"query": "sqlite", "hiring": true})
	if r.Count != 1 || r.Items[0].(c.SocialPost).Text != "SQLite role" {
		t.Fatal(r)
	}
	f.AddJSON(firebase+"/v0/item/123.json", `{"title":"Who is hiring?","by":"whoishiring","descendants":35}`)
	r = run(t, f, "hn", map[string]any{"hiring": true})
	if r.Count != 1 || r.Items[0].(c.SocialPost).Comments != 35 {
		t.Fatal(r)
	}
	f.AddBody(bsky+"/xrpc/app.bsky.feed.searchPosts?limit=20&q=sqlite", 403, "text/plain", nil)
	r = run(t, f, "bluesky", map[string]any{"query": "sqlite"})
	if r.OK || r.ExitCode() != c.ExitUpstreamRefused || len(r.Warnings) == 0 {
		t.Fatal(r)
	}
}

func TestNewsBlockedStatusAndErrorChallenge(t *testing.T) {
	cf := []byte(`<html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure /cdn-cgi/challenge-platform</body></html>`)
	for _, status := range []int{403, 503} {
		f := nettest.New().AddBody("https://example.org/feed", status, "text/html", cf)
		_, err := fetch(t.Context(), f.Env(), "news", "https://example.org/feed")
		var ne *c.NetError
		if !errors.As(err, &ne) || ne.Kind != c.ErrChallenge || ne.Status != status {
			t.Fatalf("status %d: expected ErrChallenge, got %v", status, err)
		}
	}
	f := nettest.New().
		AddBody(gnews+"/rss/search?ceid=US%3Aen&gl=US&hl=en-US&q=sqlite+when%3A24h", 503, "text/html", cf).
		AddJSON(gdelt+"/api/v2/doc/doc?format=json&maxrecords=20&mode=artlist&query=sqlite&timespan=24h", `{"articles":[{"url":"https://example.org/1","title":"SQLite 4","domain":"example.org"}]}`)
	r := run(t, f, "news", map[string]any{"query": "sqlite"})
	if !r.OK || !r.Partial || r.Count != 1 {
		t.Fatalf("expected partial news ok, got %+v", r)
	}
	if len(r.Sources) != 2 || r.Sources[0].Status != c.SourceBlocked {
		t.Fatalf("expected blocked status for challenged news feed, got %+v", r.Sources)
	}
}
