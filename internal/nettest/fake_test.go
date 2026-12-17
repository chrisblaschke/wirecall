package nettest

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestFetch(t *testing.T) {
	f := New().
		AddHTML("https://acme.example/", "<title>Acme</title>").
		AddJSON("https://api.example/x", map[string]int{"n": 1}).
		AddFetchError("GET", "https://www.linkedin.com/in/x", &contracts.NetError{Kind: contracts.ErrRateLimited, Status: 999})
	ctx := context.Background()

	r, err := f.Fetch(ctx, contracts.HTTPRequest{URL: "https://acme.example/", Header: map[string]string{"Accept": "text/html"}})
	if err != nil || r.Status != 200 || r.FinalURL != "https://acme.example/" || string(r.Body) != "<title>Acme</title>" || r.Get("content-type") != "text/html; charset=utf-8" {
		t.Fatalf("html: %+v %v", r, err)
	}
	r.Body[0] = 'X'
	if again, _ := f.Fetch(ctx, contracts.HTTPRequest{URL: "https://acme.example/"}); again.Body[0] != '<' {
		t.Fatal("fixture bodies must be copied")
	}
	if r, _ := f.Fetch(ctx, contracts.HTTPRequest{Method: "HEAD", URL: "https://acme.example/"}); r.Body != nil || r.Status != 200 {
		t.Fatal("HEAD fallback")
	}
	if r, _ := f.Fetch(ctx, contracts.HTTPRequest{URL: "https://api.example/x", MaxBytes: 3}); string(r.Body) != `{"n` || !r.Truncated {
		t.Fatal("MaxBytes")
	}
	var ne *contracts.NetError
	if _, err := f.Fetch(ctx, contracts.HTTPRequest{URL: "https://www.linkedin.com/in/x"}); !errors.As(err, &ne) || ne.Kind != contracts.ErrRateLimited {
		t.Fatalf("error fixture %v", err)
	}
	if _, err := f.Fetch(ctx, contracts.HTTPRequest{Method: "POST", URL: "https://acme.example/"}); !errors.As(err, &ne) || ne.Kind != contracts.ErrUnreachable {
		t.Fatalf("missing fixture %v", err)
	}
	if f.Count("http") != 6 || f.URLs()[3] != "GET https://api.example/x" || f.Requests()[0].Header["Accept"] != "text/html" {
		t.Fatalf("calls %v", f.URLs())
	}
	f.Reset()
	if len(f.Calls()) != 0 {
		t.Fatal("Reset")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.Fetch(cancelled, contracts.HTTPRequest{URL: "https://acme.example/"}); !errors.Is(err, context.Canceled) {
		t.Fatal("context")
	}
}

func TestDNSSMTPSearchAndHooks(t *testing.T) {
	f := New().
		AddDNS("mx", "Acme.Example.", contracts.DNSAnswer{MX: []contracts.MXRecord{{Host: "mx1.acme.example", Pref: 10}}}).
		AddSMTP("acme.example", contracts.SMTPResult{MXHost: "mx1.acme.example", Recipients: []contracts.SMTPRecipientResult{{Address: "jane@acme.example", Code: 250, Verdict: "accepted"}}}).
		AddSearch("acme ceo", contracts.SearchHit{Title: "a", URL: "https://a"}, contracts.SearchHit{Title: "b", URL: "https://b"})
	ctx := context.Background()
	if a, err := f.Resolve(ctx, contracts.DNSQuery{Name: "acme.example", Type: "MX"}); err != nil || a.MX[0].Pref != 10 || a.Type != "MX" || a.Name != "Acme.Example." {
		t.Fatalf("dns %+v", a)
	}
	if a, _ := f.Resolve(ctx, contracts.DNSQuery{Name: "nope.example", Type: "A"}); !a.NXDomain {
		t.Fatal("NXDomain")
	}
	if r, err := f.ProbeSMTP(ctx, contracts.SMTPProbe{Domain: "ACME.example", Recipients: []string{"jane@acme.example"}}); err != nil || r.Recipients[0].Code != 250 || r.Domain != "acme.example" {
		t.Fatalf("smtp %+v %v", r, err)
	}
	if r, err := f.ProbeSMTP(ctx, contracts.SMTPProbe{Domain: "other.example"}); err == nil || r.Reason != "smtp_unreachable" {
		t.Fatal("missing SMTP fixture must look like a blocked port")
	}
	if hits, _ := f.Search(ctx, contracts.SearchQuery{Query: "acme ceo", Limit: 1}); len(hits) != 1 || hits[0].Rank != 1 {
		t.Fatalf("search %v", hits)
	}
	if hits, err := f.Search(ctx, contracts.SearchQuery{Query: "unknown"}); err != nil || len(hits) != 0 {
		t.Fatal("unknown query")
	}
	f.OnFetch = func(_ context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
		if r.URL == "https://hook.example" {
			return &contracts.HTTPResponse{Status: 204}, nil
		}
		return nil, nil
	}
	if r, err := f.Fetch(ctx, contracts.HTTPRequest{URL: "https://hook.example"}); err != nil || r.Status != 204 {
		t.Fatal("hook")
	}
	env := f.Env()
	if env.Net != contracts.Net(f) || env.Search != contracts.WebSearcher(f) {
		t.Fatal("Env")
	}
	if f.Count("dns") != 2 || f.Count("smtp") != 2 || f.Count("search") != 2 {
		t.Fatalf("counts %+v", f.Calls())
	}
}

func TestConcurrent(t *testing.T) {
	f := New().AddHTML("https://a.example/", "x")
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			f.Fetch(context.Background(), contracts.HTTPRequest{URL: "https://a.example/"})
			f.AddHTML("https://b.example/", "y")
		})
	}
	wg.Wait()
	if f.Count("http") != 50 {
		t.Fatal("lost calls")
	}
}
