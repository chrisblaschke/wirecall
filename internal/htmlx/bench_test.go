package htmlx

import (
	"net/http"
	"strings"
	"testing"
)

var (
	benchArticleHTML = []byte(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Engineering Deep Dive: Scaling Distributed Systems</title>
  <meta name="description" content="How we reduced latency and improved reliability across services.">
  <link rel="canonical" href="https://example.com/blog/scaling-distributed-systems">
  <script>window.__DATA__ = {"big": "` + strings.Repeat("abcdef0123456789", 256) + `"};</script>
  <style>body { font-family: sans-serif; color: #222; } .nav { display: flex; }</style>
</head>
<body>
  <header><nav><a href="/">Home</a><a href="/blog">Blog</a><a href="/docs">Docs</a></nav></header>
  <main>
    <article>
      <h1>Scaling Distributed Systems Without Breaking Simplicity</h1>
      <p>Modern infrastructure often sits behind Cloudflare, Fastly, or AWS WAF to absorb traffic spikes and mitigate automated abuse without disrupting real readers.</p>
      ` + strings.Repeat(`<h2>Section Heading</h2><p>In practice, bounding concurrency with a fixed-size worker semaphore avoids overwhelming upstream origin servers while keeping p99 latencies predictable. See <a href="https://example.com/docs/concurrency">the concurrency guide</a> for details.</p><ul><li>Measure before optimizing</li><li>Keep state minimal</li><li>Fail loudly on errors</li></ul>`, 12) + `
    </article>
  </main>
  <footer><p>Copyright Example Corp.</p></footer>
</body>
</html>`)

	benchChallengeHTML = []byte(`<!DOCTYPE html>
<html>
<head><title>Just a moment...</title></head>
<body>
  <div id="cf-wrapper">
    <h1>Checking your browser before accessing example.com.</h1>
    <p>Please enable JavaScript and cookies to continue.</p>
    <div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div>
  </div>
</body>
</html>`)

	benchChallengeHeaders = http.Header{
		"Content-Type": {"text/html; charset=utf-8"},
		"Server":       {"cloudflare"},
	}

	benchArticleHeaders = http.Header{
		"Content-Type": {"text/html; charset=utf-8"},
		"Server":       {"cloudflare"},
	}

	benchRSS = []byte(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <title>Engineering Feed</title>
  <link>https://example.com/blog</link>
  <description>Latest systems engineering articles.</description>
  ` + strings.Repeat(`<item>
    <title>Release Notes &amp; Performance Update</title>
    <link>https://example.com/blog/post</link>
    <pubDate>Tue, 14 Apr 2026 12:00:00 GMT</pubDate>
    <description><![CDATA[<p>Reduced allocations by <b>40%</b> across parsers and <a href="https://example.com/bench">benchmarks</a>.</p>]]></description>
  </item>`, 30) + `
</channel></rss>`)

	benchAtom = []byte(`<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Go Engineering Blog</title>
  <subtitle>Design notes and releases</subtitle>
  <updated>2026-04-14T12:00:00Z</updated>
  <link href="https://example.com/feed.atom" rel="self"/>
  <link href="https://example.com/blog" rel="alternate"/>
  ` + strings.Repeat(`<entry>
    <title>Concurrency Patterns in Practice</title>
    <link href="https://example.com/blog/concurrency" rel="alternate"/>
    <updated>2026-04-10T09:30:00Z</updated>
    <summary type="html">&lt;p&gt;Structured concurrency with bounded worker pools.&lt;/p&gt;</summary>
  </entry>`, 30) + `
</feed>`)
)

func BenchmarkParse(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(int64(len(benchArticleHTML)))
	for b.Loop() {
		doc := Parse(benchArticleHTML, "text/html; charset=utf-8")
		if doc == nil {
			b.Fatal("nil doc")
		}
	}
}

func BenchmarkSanitizeAndMarkdown(b *testing.B) {
	b.ReportAllocs()
	b.SetBytes(int64(len(benchArticleHTML)))
	for b.Loop() {
		doc := Parse(benchArticleHTML, "text/html; charset=utf-8")
		Sanitize(doc)
		md := ToMarkdown(doc)
		if len(md) == 0 {
			b.Fatal("empty markdown")
		}
	}
}

func BenchmarkDetectChallenge(b *testing.B) {
	b.Run("challenge", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchChallengeHTML)))
		for b.Loop() {
			_, blocked := DetectChallenge(403, benchChallengeHeaders, benchChallengeHTML)
			if !blocked {
				b.Fatal("expected blocked")
			}
		}
	})
	b.Run("article", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchArticleHTML)))
		for b.Loop() {
			_, blocked := DetectChallenge(200, benchArticleHeaders, benchArticleHTML)
			if blocked {
				b.Fatal("unexpected blocked")
			}
		}
	})
}

func BenchmarkParseFeed(b *testing.B) {
	b.Run("rss2", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchRSS)))
		for b.Loop() {
			feed, ok := ParseFeed(benchRSS, "application/rss+xml", 50)
			if !ok || len(feed.Items) != 30 {
				b.Fatalf("unexpected feed: ok=%v items=%d", ok, len(feed.Items))
			}
		}
	})
	b.Run("atom", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchAtom)))
		for b.Loop() {
			feed, ok := ParseFeed(benchAtom, "application/atom+xml", 50)
			if !ok || len(feed.Items) != 30 {
				b.Fatalf("unexpected feed: ok=%v items=%d", ok, len(feed.Items))
			}
		}
	})
}
