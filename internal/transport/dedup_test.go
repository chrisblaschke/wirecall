package transport

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestDNSFlightCancellation(t *testing.T) {
	for _, op := range []string{"Resolve", "ips"} {
		t.Run(op, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := session(t, spec(contracts.DirectedSpec{DNS: true}), "example.com", nil, publicIP)
				var calls atomic.Int32
				release := make(chan struct{})
				wait := func(ctx context.Context) error {
					calls.Add(1)
					select {
					case <-release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				s.lookupMX = func(ctx context.Context, _ string) ([]*net.MX, error) {
					return []*net.MX{{Host: "mx.example.net."}}, wait(ctx)
				}
				s.lookup = func(ctx context.Context, _ string) ([]netip.Addr, error) {
					return []netip.Addr{netip.MustParseAddr(publicIP)}, wait(ctx)
				}
				run := func(ctx context.Context) error {
					if op == "ips" {
						_, err := s.ips(ctx, contracts.ClassDirected, "example.com")
						return err
					}
					_, err := s.Resolve(ctx, contracts.DNSQuery{Name: "example.com", Type: "MX"})
					return err
				}
				ctx, cancel := context.WithCancel(t.Context())
				first := make(chan error, 1)
				go func() { first <- run(ctx) }()
				synctest.Wait()
				var wg sync.WaitGroup
				for range 12 {
					wg.Go(func() {
						if err := run(t.Context()); err != nil {
							t.Errorf("shared waiter: %v", err)
						}
					})
				}
				synctest.Wait()
				cancel()
				if err := <-first; kindOf(err) != contracts.ErrTimeout {
					t.Fatalf("first waiter: %v", err)
				}
				close(release)
				wg.Wait()
				if err := run(t.Context()); err != nil || calls.Load() != 1 || s.Summary().DNS != 1 {
					t.Fatalf("cache hit: %v, lookups %d, events %d", err, calls.Load(), s.Summary().DNS)
				}
			})
		})
	}
}

func TestResolveCache(t *testing.T) {
	s := session(t, spec(contracts.DirectedSpec{DNS: true}), "example.com", nil, publicIP)
	s.lookupMX = func(_ context.Context, name string) ([]*net.MX, error) {
		switch name {
		case "absent.example.com":
			return nil, &net.DNSError{IsNotFound: true}
		case "retry.example.com":
			return nil, &net.DNSError{IsTemporary: true}
		}
		return []*net.MX{{Host: "mx.example.net."}}, nil
	}
	for _, q := range []contracts.DNSQuery{{Name: "EXAMPLE.COM.", Type: "mx"}, {Name: "example.com", Type: "MX"}} {
		ans, err := s.Resolve(t.Context(), q)
		if err != nil || len(ans.MX) != 1 || ans.MX[0].Host != "mx.example.net" || !s.dnsInScope(ans.MX[0].Host) {
			t.Fatalf("MX: %+v, %v", ans, err)
		}
		ans.MX[0].Host = "mutated"
	}
	for range 2 {
		ans, err := s.Resolve(t.Context(), contracts.DNSQuery{Name: "absent.example.com", Type: "MX"})
		if err != nil || !ans.NXDomain {
			t.Fatalf("negative answer: %+v, %v", ans, err)
		}
		if _, err := s.Resolve(t.Context(), contracts.DNSQuery{Name: "retry.example.com", Type: "MX"}); kindOf(err) != contracts.ErrUnreachable {
			t.Fatalf("temporary failure: %v", err)
		}
	}
	if _, err := s.Resolve(t.Context(), contracts.DNSQuery{Name: "example.com", Type: "MX", DoH: "google"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("system answer used for undeclared DoH provider: %v", err)
	}
	if s.Summary().DNS != 4 || s.requests != 4 {
		t.Fatalf("want one MX, one NXDOMAIN and two transient attempts, got %+v", s.Summary())
	}
}

func TestSMTPMXCache(t *testing.T) {
	port25DownUntil.Store(0)
	q := contracts.DNSQuery{Name: "EXAMPLE.COM.", Type: "mx"}
	p := contracts.SMTPProbe{Domain: "example.com", Recipients: []string{"test@example.com"}}
	for _, probeFirst := range []bool{true, false} {
		s := session(t, spec(contracts.DirectedSpec{SMTP: true}), p.Domain, nil, publicIP)
		s.o.MaxRequests = 1
		s.lookupMX = func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "."}}, nil
		}
		resolve := func() {
			a, err := s.Resolve(t.Context(), q)
			if err != nil || len(a.MX) != 1 || a.MX[0].Host != "." {
				t.Fatal(a, err)
			}
			a.MX[0].Host = "mutated"
		}
		if !probeFirst {
			s.o.MaxRequests = 2
			resolve()
		}
		if res, err := s.ProbeSMTP(t.Context(), p); err != nil || res.Reason != "no_mx" {
			t.Fatal(res, err)
		}
		resolve()
		if s.Summary().DNS != 1 || s.requests != s.o.MaxRequests {
			t.Fatalf("probeFirst=%v: requests=%d events=%+v", probeFirst, s.requests, s.Summary())
		}
		s.Close()
		if _, err := s.Resolve(t.Context(), q); kindOf(err) != contracts.ErrScope {
			t.Fatalf("closed session: %v", err)
		}
	}
}

func TestSMTPSharedMXCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := session(t, spec(contracts.DirectedSpec{SMTP: true}), "example.com", nil, publicIP)
		s.o.MaxRequests = 1
		gate := make(chan struct{})
		s.lookupMX = func(ctx context.Context, _ string) ([]*net.MX, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-gate:
				return []*net.MX{{Host: "mail.example.net."}}, nil
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		probed := make(chan string, 1)
		go func() {
			res, err := s.ProbeSMTP(ctx, contracts.SMTPProbe{Domain: "example.com", Recipients: []string{"test@example.com"}})
			if err != nil {
				t.Error(err)
			}
			probed <- res.Reason
		}()
		synctest.Wait()
		done := make(chan error, 1)
		go func() {
			_, err := s.Resolve(t.Context(), contracts.DNSQuery{Name: "example.com", Type: "MX"})
			done <- err
		}()
		synctest.Wait()
		cancel()
		if reason := <-probed; reason != "timeout" {
			t.Fatalf("got %s", reason)
		}
		close(gate)
		if err := <-done; err != nil || s.Summary().DNS != 1 || !s.dnsInScope("mail.example.net") {
			t.Fatal(err, s.Summary())
		}
	})
}

func TestSMTPImplicitMXRetry(t *testing.T) {
	s := session(t, spec(contracts.DirectedSpec{SMTP: true}), "example.com", nil, publicIP)
	s.lookupMX = func(context.Context, string) ([]*net.MX, error) { return nil, &net.DNSError{IsTemporary: true} }
	if _, reason := s.mxHosts(t.Context(), "example.com"); reason != "no_mx" {
		t.Fatal(reason)
	}
	s.lookupMX = func(context.Context, string) ([]*net.MX, error) { return nil, nil }
	for range 2 {
		got, reason := s.mxHosts(t.Context(), "example.com")
		if reason != "" || len(got) != 1 || got[0] != "example.com" {
			t.Fatal(got, reason)
		}
	}
	if s.Summary().DNS != 3 {
		t.Fatalf("want two MX and one address lookup: %+v", s.Summary())
	}
}

func TestDNSCacheTypes(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		typ := uint16(1)
		data := []byte{1, 2, 3, 4}
		if r.URL.Query().Get("dns") == base64.RawURLEncoding.EncodeToString(dohMessage("example.com", 16)) {
			typ, data = 16, []byte{2, 'o', 'k'}
		}
		w.Write(dnsMsg("example.com", typ, func(int) []byte { return data }))
	}))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{DNS: true}, dohOrigins["google"]), "example.com", srv, publicIP)
	for range 2 {
		for typ, want := range map[string]string{"A": "1.2.3.4", "TXT": "ok"} {
			ans, err := s.Resolve(t.Context(), contracts.DNSQuery{Name: "example.com", Type: typ, DoH: "google"})
			if err != nil || len(ans.Records) != 1 || ans.Records[0] != want {
				t.Fatalf("%s: %+v %v", typ, ans, err)
			}
			ans.Records[0] = "changed"
		}
	}
	if sum := s.Summary(); sum.HTTP != 2 || sum.DNS != 3 { // two DoH responses plus one dial lookup
		t.Fatalf("unexpected DoH work: %+v", sum)
	}
}

func TestHTTPDedup(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "original")
		io.WriteString(w, r.Method+r.URL.RequestURI())
	}))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite}), "example.com", srv, publicIP)
	var wg sync.WaitGroup
	for range 6 {
		for _, method := range []string{"GET", "HEAD"} {
			for _, req := range []contracts.HTTPRequest{
				{Method: method, Source: "directed", URL: "HTTPS://EXAMPLE.COM:443#section"},
				{Method: method, Source: "discovered", URL: "https://example.com/"},
			} {
				wg.Go(func() {
					resp, err := s.Fetch(t.Context(), req)
					want := "GET/"
					if method == "HEAD" {
						want = ""
					}
					if err != nil || string(resp.Body) != want || resp.Get("X-Test") != "original" {
						t.Errorf("%s: %+v %v", method, resp, err)
						return
					}
					resp.Header["X-Test"][0] = "changed"
					if len(resp.Body) > 0 {
						resp.Body[0] = 'X'
					}
				})
			}
		}
	}
	wg.Wait()
	for _, query := range []string{"?a=1&a=2", "?a=2&a=1"} {
		resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "https://example.com" + query})
		if err != nil || string(resp.Body) != "GET/"+query {
			t.Fatalf("query changed: %+v %v", resp, err)
		}
	}
	if n := s.Summary().HTTP; n != 4 {
		t.Fatalf("got %d network requests, want GET, HEAD and two queries", n)
	}
}

func TestHTTPCachePolicy(t *testing.T) {
	for status, want := range map[int]int{200: 1, 404: 1, 410: 1, 429: 2, 500: 2, 503: 2} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			defer srv.Close()
			s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSeedOnly, AllowHTTP: true}), "example.com", srv, publicIP)
			for range 2 {
				resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "http://example.com/careers"})
				if resp == nil || resp.Status != status || (err != nil) != (status == 429) {
					t.Fatalf("%+v %v", resp, err)
				}
			}
			if got := s.Summary().HTTP; got != want {
				t.Fatalf("hits %d, want %d", got, want)
			}
		})
	}
	s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSeedOnly}), "example.com", nil, publicIP)
	var calls atomic.Int32
	s.connect = func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("offline")
	}
	for range 2 {
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "https://example.com/"}); kindOf(err) != contracts.ErrUnreachable {
			t.Fatalf("network failure: %v", err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("transient dial cached: %d attempts", calls.Load())
	}
}

func TestHTTPCacheRequiresAuthority(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "https://example.org/ok", http.StatusFound)
			return
		}
		fmt.Fprint(w, r.Header.Get("Authorization") != "", " ", r.Header.Get("Accept"))
	}))
	defer srv.Close()
	sp := spec(contracts.DirectedSpec{}, "https://api.github.com", "https://example.org")
	sp.Sources = append(sp.Sources, contracts.SourceSpec{ID: "narrow", Origins: []string{"https://api.github.com"}})
	s := session(t, sp, "", srv, publicIP)
	s.o.Config.GitHubToken = "test-token"
	for _, raw := range []string{"https://example.org/ok", "https://api.github.com/hop"} {
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: raw}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "narrow", URL: raw}); kindOf(err) != contracts.ErrScope {
			t.Fatalf("narrow source reused a forbidden URL or redirect at %s: %v", raw, err)
		}
	}
	for _, tt := range []struct{ source, accept, want string }{
		{"src", "text/plain", "true text/plain"},
		{"directed", "text/plain", "false text/plain"},
		{"discovered", "text/html", "false text/html"},
	} {
		resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: tt.source, URL: "https://api.github.com/user", Header: map[string]string{"accept": tt.accept}})
		if err != nil || string(resp.Body) != tt.want {
			t.Fatalf("%s: %+v %v", tt.source, resp, err)
		}
	}
}

func TestDiscoveredCacheScope(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "a.github.io" {
			http.Redirect(w, r, "https://b.github.io/", http.StatusFound)
		}
	}))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{MaxDiscovered: 2}), "", srv, publicIP)
	s.corpus = []string{"https://a.github.io/ https://example.org"}
	for _, req := range []contracts.HTTPRequest{
		{Source: "discovered", URL: "https://example.org"},
		{Source: "directed", URL: "https://EXAMPLE.ORG:443/"},
	} {
		if _, err := s.Fetch(t.Context(), req); err != nil {
			t.Fatal(err)
		}
	}
	if s.discLeft != 1 || s.Summary().HTTP != 1 {
		t.Fatalf("duplicate discovery cost budget or network work: %+v", s.Summary())
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "https://a.github.io/"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("discovered redirect crossed tenants: %v", err)
	}
	s.Close()
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "https://example.org"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("cache survived closed session: %v", err)
	}
}

func TestLocalPacing(t *testing.T) {
	saved := hostGap
	hostGap = time.Hour
	defer func() { hostGap = saved }()
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	for _, host := range []string{"127.0.0.2", "localhost", "[::1]", "paced.example.com"} {
		raw := "http://" + host
		s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSeedOnly, AllowHTTP: true}), raw, srv, "127.0.0.1")
		src := "local"
		if host == "paced.example.com" {
			src = "directed"
			s.lookup = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr(publicIP)}, nil
			}
		} else {
			backend, err := config.ParseSearchURL(raw)
			if err != nil {
				t.Fatal(err)
			}
			s.local = backend
		}
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: src, URL: raw}); err != nil {
			t.Fatal(err)
		}
		key := seedHost(raw)
		hostMu.Lock()
		h := hosts[key]
		paced := h != nil && h.next.After(time.Now())
		delete(hosts, key)
		hostMu.Unlock()
		if h == nil || paced != (src == "directed") {
			t.Errorf("host %s paced=%t", host, paced)
		}
	}
}

func BenchmarkHTTPDedup(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer srv.Close()
	s := session(b, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite, AllowHTTP: true}), "example.com", srv, publicIP)
	if _, err := s.Fetch(b.Context(), contracts.HTTPRequest{Source: "directed", URL: "http://EXAMPLE.COM:80"}); err != nil {
		b.Fatal(err)
	}
	req := contracts.HTTPRequest{Source: "discovered", URL: "http://example.com/"}
	for b.Loop() {
		if _, err := s.Fetch(b.Context(), req); err != nil {
			b.Fatal(err)
		}
	}
	if s.Summary().HTTP != 1 {
		b.Fatal("unexpected network request")
	}
}

func BenchmarkDNSDedup(b *testing.B) {
	s := session(b, spec(contracts.DirectedSpec{DNS: true}), "example.com", nil, publicIP)
	s.lookupMX = func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mail.example.com."}}, nil }
	q := contracts.DNSQuery{Name: "example.com", Type: "MX"}
	if _, err := s.Resolve(b.Context(), q); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := s.Resolve(b.Context(), q); err != nil {
			b.Fatal(err)
		}
	}
	if s.Summary().DNS != 1 {
		b.Fatal("unexpected DNS request")
	}
}
