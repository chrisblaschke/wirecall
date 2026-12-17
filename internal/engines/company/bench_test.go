package company

import (
	"net/http"
	"strings"
	"testing"

	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

var (
	benchTechHTML = []byte(`<!DOCTYPE html>
<html>
<head>
  <meta name="generator" content="Next.js 15">
  <link rel="preconnect" href="https://js.stripe.com">
  <link rel="preconnect" href="https://cdn.jsdelivr.net">
  <link rel="modulepreload" href="/_next/static/chunks/main-abc123.js">
  <link rel="stylesheet" href="/_next/static/css/tailwind.css">
  <script src="https://cdn.segment.com/analytics.js/v1/abc/analytics.min.js"></script>
</head>
<body>
  <div id="__next" data-reactroot="">
    <main class="container mx-auto px-4">
      <h1>Acme Platform</h1>
      ` + strings.Repeat(`<section class="py-4"><p>Enterprise infrastructure built for speed.</p><a href="/docs">Docs</a></section>`, 20) + `
    </main>
  </div>
  <script id="__NEXT_DATA__" type="application/json">{"props":{}}</script>
</body>
</html>`)

	benchTechHeaders = http.Header{
		"Server":            {"cloudflare"},
		"Cf-Ray":            {"89abcd123456-DFW"},
		"X-Vercel-Id":       {"iad1::abcde-12345"},
		"X-Powered-By":      {"Next.js"},
		"Content-Type":      {"text/html; charset=utf-8"},
		"Cache-Control":     {"public, max-age=3600"},
		"X-Frame-Options":   {"DENY"},
		"Referrer-Policy":   {"strict-origin-when-cross-origin"},
		"Strict-Transport":  {"max-age=63072000"},
		"X-Content-Options": {"nosniff"},
	}
)

func BenchmarkFingerprintPage(b *testing.B) {
	doc := htmlx.Parse(benchTechHTML, "text/html")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		var s signals
		s.page(doc, benchTechHeaders, "https://acme.example/")
		if len(s) < 5 {
			b.Fatalf("expected >=5 signals, got %d", len(s))
		}
	}
}
