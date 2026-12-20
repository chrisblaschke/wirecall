package webpage

import (
	"strings"
	"testing"
	"testing/synctest"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func TestParallelClaimsNextFreeIndex(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate, done := make(chan struct{}), make(chan struct{})
		var calls [9]int
		go func() {
			defer close(done)
			parallel(len(calls), func(i int) {
				calls[i]++
				if i == 0 {
					<-gate
				}
			})
		}()
		synctest.Wait()
		if calls[4] != 1 || calls[8] != 1 {
			t.Error("idle workers left work behind index 0", calls)
		}
		close(gate)
		<-done
		for i, n := range calls {
			if n != 1 {
				t.Errorf("index %d called %d times", i, n)
			}
		}
	})
}

func TestMalformedFeed(t *testing.T) {
	const u = "https://example.org/feed"
	for _, tc := range []struct{ mime, body string }{
		{"application/rss+xml; charset=UTF-8", "broken"},
		{"application/atom+xml", "<note/>"},
		{"application/rdf+xml", "<rdf:RDF"},
		{"application/xml", `<?xml version="1.0"?><!-- feed --><rss><channel>`},
		{"text/xml", `<?xml version="1.0" encoding="ISO-8859-1"?><rss><channel>`},
		{"text/xml", "<feed><title>Example</title></feed>garbage"},
		{"", "<!-- comment --><feed><title>Example</title>"},
		{"text/plain", "<rss><channel></rss>"},
		{"", "<rss><channel>" + strings.Repeat("<item><title>Item</title></item>", 200) + "<item></channel></rss>"},
	} {
		f := nettest.New().AddBody(u, 200, tc.mime, []byte(tc.body))
		if _, err := Read(t.Context(), f, contracts.HTTPRequest{URL: u}, contracts.Input{}); err == nil || !strings.Contains(err.Error(), "malformed feed") {
			t.Errorf("%s: %v", tc.mime, err)
		}
	}
	isoFeed := []byte(`<?xml version="1.0" encoding="ISO-8859-1"?><rss><channel><title>Cafe</title><item><title>Hello</title><link>https://example.org/1</link></item></channel></rss>`)
	f := nettest.New().AddBody(u, 200, "text/plain", isoFeed)
	p, err := Read(t.Context(), f, contracts.HTTPRequest{URL: u}, contracts.Input{})
	if err != nil || p.Title != "Cafe" || len(p.Links) != 1 || !strings.Contains(p.Content, "Hello") {
		t.Fatalf("expected ISO-8859-1 text/plain feed to parse, got %+v err=%v", p, err)
	}
}

func TestShellTextDoesNotChangeOutput(t *testing.T) {
	body := []byte("<title>My Page</title><p>Mixed CASE</p><h2>Details</h2><p>New Text</p>")
	for _, format := range []string{"json", "text"} {
		p := contracts.Page{Format: format}
		if err := renderHTML(&p, body, contracts.Input{}, false); err != nil || !strings.Contains(p.Content, "My Page Mixed CASE Details New Text") {
			t.Fatal(p.Content, err)
		}
		if err := renderHTML(&p, body, contracts.Input{Args: map[string]any{"section": "Details"}}, false); err != nil || !strings.Contains(p.Content, "Details New Text") || strings.Contains(p.Content, "Mixed CASE") {
			t.Fatal(p.Content, err)
		}
	}
}
