package transport

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestMain(m *testing.M) {
	hostGap = 0
	os.Exit(m.Run())
}

const publicIP = "93.184.215.14"

func spec(d contracts.DirectedSpec, origins ...string) contracts.EngineSpec {
	return contracts.EngineSpec{
		Path:     []string{"test"},
		Args:     []contracts.ArgSpec{{Name: "target", Kind: contracts.ArgString, Target: contracts.TargetURL}},
		Sources:  []contracts.SourceSpec{{ID: "src", Origins: origins, Sends: []string{"query"}}},
		Directed: d,
	}
}

// session builds a traced session whose DNS answers ip for every name and
// whose dials all land on srv, so policy runs exactly as in production.
func session(t testing.TB, sp contracts.EngineSpec, target string, srv *httptest.Server, ip string) *Session {
	t.Helper()
	s, err := New(Options{Spec: sp, Input: contracts.Input{Args: map[string]any{"target": target}}, MaxRequests: 50, TraceNet: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.lookup = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr(ip)}, nil }
	s.connect = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	s.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	return s
}

func kindOf(err error) contracts.NetErrKind {
	var ne *contracts.NetError
	if errors.As(err, &ne) {
		return ne.Kind
	}
	return ""
}

func TestPermitted(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "10.1.1.1", "192.168.2.4", "172.16.0.1", "169.254.169.254", "100.64.0.1",
		"fc00::1", "fe80::1", "::ffff:10.0.0.1", "224.0.0.1", "ff02::1", "0.0.0.0", "::", "64:ff9b::a00:1", "2002:7f00:1::",
		"64:ff9b:1:7f00:0:100::", "192.0.2.1", "2001:db8::1"} {
		if permitted(netip.MustParseAddr(s)) {
			t.Errorf("%s permitted", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700::1111", "64:ff9b::808:808", "::ffff:1.1.1.1"} {
		if !permitted(netip.MustParseAddr(s)) {
			t.Errorf("%s blocked", s)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	for _, h := range []string{"0x7f.1", "2130706433", "017.0.0.1", "127.1", "a.0x10", "fe80::1%eth0", "bad host", "-x.com"} {
		if got, err := normalizeHost(h); err == nil {
			t.Errorf("%q accepted as %q", h, got)
		}
	}
	for in, want := range map[string]string{
		"Example.COM.": "example.com", "bücher.de": "xn--bcher-kva.de", "MÜNCHEN.de": "xn--mnchen-3ya.de",
		"例え.テスト": "xn--r8jz45g.xn--zckzah", "_dmarc.acme.com": "_dmarc.acme.com", "1.2.3.4": "1.2.3.4", "0:0::1": "::1",
	} {
		if got, err := normalizeHost(in); err != nil || got != want {
			t.Errorf("normalizeHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestASCIILabels(t *testing.T) {
	label := strings.Repeat("a", 63)
	long := strings.Repeat(label+".", 3) + label[:61]
	for _, host := range []string{"_dmarc.example.org", long} {
		if got, err := toASCII(host); err != nil || got != host {
			t.Fatal(got, err)
		}
	}
	if n := testing.AllocsPerRun(100, func() { _, _ = toASCII(long) }); n != 0 {
		t.Fatalf("ASCII conversion allocated %g times", n)
	}
	for _, dot := range []string{"。", "．", "｡"} {
		if got, err := toASCII("bücher" + dot + "de"); err != nil || got != "xn--bcher-kva.de" {
			t.Fatal(got, err)
		}
	}
	for host, want := range map[string]string{
		long + "b": "host name too long", label + "a": "invalid host name",
		long + "b.-bad": "invalid host name", "a-.\xff": "invalid host name",
		"a..b": "invalid host name", "a.\xff": "invalid UTF-8 in host",
	} {
		if _, err := toASCII(host); err == nil || err.Error() != want {
			t.Fatalf("%q: got %v, want %s", host, err, want)
		}
	}
}

func TestSeedHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://www.Acme.com/about": "www.acme.com", "jane@acme.io": "acme.io", "stripe.com": "stripe.com",
		"github:jane": "", "satya-nadella": "", "Acme Corp": "", "ftp://acme.com": "", "http://0x7f.1/": "",
	} {
		if got := seedHost(in); got != want {
			t.Errorf("seedHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestObservedIn(t *testing.T) {
	text := corpusText([]byte(`<a href="https://a.com/x?y=1&amp;z=2">x</a> {"u":"https:\/\/b.com\/p"} /l/?uddg=https%3A%2F%2Fc.com%2Fq&rut=1`))
	for _, u := range []string{"https://a.com/x?y=1&z=2", "https://a.com/x", "https://b.com/p", "https://c.com/q"} {
		if !observedIn(text, u) && !observedIn(text, percentDecode(u)) {
			t.Errorf("%s not observed", u)
		}
	}
	for _, u := range []string{"https://a.co", "https://a.com/x?y=12", "https://b.com/pp", "https://d.com"} {
		if observedIn(text, u) {
			t.Errorf("%s wrongly observed", u)
		}
	}
}

func TestFixedHeadersAndCredentials(t *testing.T) {
	var got http.Header
	var host string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, host = r.Header.Clone(), r.Host
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "https://example.com/done", http.StatusFound)
			return
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{}, "https://api.github.com", "https://example.com"), "", srv, publicIP)
	s.o.Config = config.Env{GitHubToken: "ghp_secret"}
	resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://api.github.com/repos/x/y?q=private",
		Header: map[string]string{"Accept": "application/json", "Referer": "https://leak", "Cookie": "a=b", "Authorization": "x", "User-Agent": "evil", "X-Track": "1"}})
	if err != nil || string(resp.Body) != "ok" {
		t.Fatalf("fetch: %v", err)
	}
	if got.Get("Authorization") != "Bearer ghp_secret" || got.Get("Accept") != "application/json" || got.Get("User-Agent") != uaDefault {
		t.Errorf("headers: %v", got)
	}
	for _, h := range []string{"Referer", "Cookie", "X-Track"} {
		if got.Get(h) != "" {
			t.Errorf("%s sent", h)
		}
	}
	// The token is chosen per hop: a redirect to another declared origin drops it.
	resp, err = s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://api.github.com/hop"})
	if err != nil || host != "example.com" || got.Get("Authorization") != "" || len(resp.Redirects) != 1 {
		t.Fatalf("redirect: err=%v host=%s auth=%q redirects=%v", err, host, got.Get("Authorization"), resp.Redirects)
	}
	for _, ev := range s.Summary().Trace {
		if strings.Contains(ev.Path, "private") || strings.Contains(fmt.Sprint(ev), "ghp_secret") {
			t.Fatalf("trace leaks: %+v", ev)
		}
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://www.sec.gov/x"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("undeclared sec.gov: %v", err)
	}
}

func TestSECUserAgentRequired(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.UserAgent()) }))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{}, "https://www.sec.gov"), "", srv, publicIP)
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://www.sec.gov/x"}); contracts.ErrorFrom(err).Code != contracts.CodeConfig {
		t.Fatalf("want config error, got %v", err)
	}
	s.o.Config.SECUserAgent = "Jane jane@example.org"
	if resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://www.sec.gov/y"}); err != nil || string(resp.Body) != "Jane jane@example.org" {
		t.Fatalf("sec UA: %v", err)
	}
}

func TestFixedRedirectPolicy(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/out":
			http.Redirect(w, r, "https://evil.org/", http.StatusFound)
		case "/wild":
			http.Redirect(w, r, "https://boards.example.net/ok", http.StatusMovedPermanently)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/http":
			http.Redirect(w, r, "http://example.com/", http.StatusFound)
		default:
			io.WriteString(w, "ok")
		}
	}))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{}, "https://example.com", "https://*.example.net"), "", srv, publicIP)
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://example.com/wild"}); err != nil {
		t.Fatalf("wildcard hop: %v", err)
	}
	for _, p := range []string{"/out", "/loop", "/http"} {
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://example.com" + p}); kindOf(err) != contracts.ErrScope {
			t.Errorf("%s: want scope error, got %v", p, err)
		}
	}
	for _, u := range []string{"https://example.net/", "https://example.com:8443/", "http://example.com/", "https://user@example.com/", "https://evil.org/"} {
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: u}); err == nil {
			t.Errorf("%s allowed", u)
		}
	}
}

func TestSSRFBlocked(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite}, "https://example.com"), "https://acme.com", srv, "10.0.0.7")
	for _, u := range []string{"https://example.com/", "https://acme.com/"} {
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: u}); kindOf(err) != contracts.ErrBlocked {
			t.Errorf("%s: want blocked, got %v", u, err)
		}
	}
	for _, u := range []string{"https://0x7f.1/", "https://2130706433/", "https://017.0.0.1/"} {
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: u}); kindOf(err) != contracts.ErrBlocked {
			t.Errorf("%s: want blocked, got %v", u, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("blocked request reached the server")
	}
	blocks := 0
	for _, ev := range s.Summary().Trace {
		if ev.Kind == contracts.EventBlock {
			blocks++
		}
	}
	if blocks != 5 {
		t.Fatalf("want 5 block events, got %d", blocks)
	}
}

func TestDirectedScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host + r.URL.Path {
		case "acme.com/":
			http.Redirect(w, r, "http://acme-cdn.net/home", http.StatusFound)
		case "www.acme.com/leave":
			http.Redirect(w, r, "http://evil.org/", http.StatusFound)
		default:
			io.WriteString(w, r.Host)
		}
	}))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite, AllowHTTP: true}), "http://www.acme.com/", srv, publicIP)
	// The seed's first chain may leave the site; its destination joins scope.
	resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "directed", URL: "http://acme.com/"})
	if err != nil || resp.FinalURL != "http://acme-cdn.net/home" {
		t.Fatalf("seed chain: %v %+v", err, resp)
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "http://img.acme-cdn.net/x"}); err != nil {
		t.Fatalf("added seed: %v", err)
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "http://www.acme.com/leave"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("follow-up left scope: %v", err)
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "http://blog.acme.com/x"}); err != nil {
		t.Fatalf("subdomain: %v", err)
	}
	for _, r := range []contracts.HTTPRequest{{URL: "http://other.com/"}, {URL: "http://acme.com:8080/"}, {Method: "POST", URL: "http://acme.com/form", Body: []byte("x")}} {
		if _, err := s.Fetch(t.Context(), r); kindOf(err) != contracts.ErrScope {
			t.Errorf("%s %s: want scope, got %v", r.Method, r.URL, err)
		}
	}
	// Without AllowHTTP, plain http is out of scope.
	s2 := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSeedOnly}), "acme.com", srv, publicIP)
	if _, err := s2.Fetch(t.Context(), contracts.HTTPRequest{URL: "http://acme.com/"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("http without AllowHTTP: %v", err)
	}
	if _, err := s2.Fetch(t.Context(), contracts.HTTPRequest{URL: "https://blog.acme.com/"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("seed_only subdomain: %v", err)
	}
}

func TestDiscovered(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "example.com" {
			io.WriteString(w, `<a href="/l/?uddg=https%3A%2F%2Ffound.org%2Fa">1</a> <a href="https://found.net/b">2</a>`)
			return
		}
		io.WriteString(w, "page")
	}))
	defer srv.Close()
	sp := spec(contracts.DirectedSpec{MaxDiscovered: 1}, "https://example.com")
	s := session(t, sp, "", srv, publicIP)
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "https://found.org/a"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("before observation: %v", err)
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://example.com/search"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "discovered", URL: "https://found.org/a"}); err != nil {
		t.Fatalf("observed URL: %v", err)
	}
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "https://found.net/b"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("budget exhausted: %v", err)
	}
}

func TestCapsAndGzip(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		gz.Write(bytes.Repeat([]byte{0}, 4<<20)) // a 4 MiB bomb is a few KiB on the wire
		gz.Close()
	}))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{}, "https://example.com"), "", srv, publicIP)
	s.o.MaxRequests = 2
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://example.com/bomb", MaxBytes: 1 << 20})
			if err != nil || !resp.Truncated || len(resp.Body) != 1<<20 {
				t.Errorf("bomb: %v", err)
			}
		})
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("single flight: %d hits", hits.Load())
	}
	s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://example.com/2"})
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://example.com/3"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("request cap: %v", err)
	}
	if ip := s.Summary().Trace[1].IP; ip != "127.0.0.1" {
		t.Errorf("trace IP %q", ip)
	}
	if sum := s.Summary(); sum.HTTP != 2 || sum.BytesIn != 5<<20 {
		t.Fatalf("summary: %+v", sum)
	}
}

func TestLocalBackend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "local") }))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("other loopback port reached") }))
	defer other.Close()
	backend, err := config.ParseSearchURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, mcp := range []bool{false, true} {
		s, _ := New(Options{Spec: spec(contracts.DirectedSpec{}, "https://example.com"), Config: config.Env{Search: backend}, MaxRequests: 5, MCP: mcp})
		resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "local", Method: "POST", URL: srv.URL + "/search", Body: []byte("q")})
		if mcp {
			if kindOf(err) != contracts.ErrScope {
				t.Errorf("MCP reached local backend: %v", err)
			}
		} else if err != nil || string(resp.Body) != "local" {
			t.Errorf("local: %v", err)
		}
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: other.URL}); kindOf(err) != contracts.ErrScope {
			t.Errorf("other loopback port: %v", err)
		}
		s.Close()
	}
}

func TestResolveScope(t *testing.T) {
	s, _ := New(Options{Spec: spec(contracts.DirectedSpec{}), Input: contracts.Input{Args: map[string]any{"target": "acme.com"}}, MaxRequests: 5})
	if _, err := s.Resolve(t.Context(), contracts.DNSQuery{Name: "acme.com", Type: "MX"}); kindOf(err) != contracts.ErrScope {
		t.Fatalf("DNS without Directed.DNS: %v", err)
	}
	s, _ = New(Options{Spec: spec(contracts.DirectedSpec{DNS: true}), Input: contracts.Input{Args: map[string]any{"target": "www.acme.com"}}, MaxRequests: 5, TraceNet: true})
	for _, q := range []contracts.DNSQuery{{Name: "evil.com", Type: "A"}, {Name: "acme.com.evil.com", Type: "TXT"}, {Name: "8.8.8.8", Type: "PTR"},
		{Name: "acme.com", Type: "CAA", DoH: "google"}} {
		if _, err := s.Resolve(t.Context(), q); kindOf(err) != contracts.ErrScope {
			t.Errorf("%+v: want scope, got %v", q, err)
		}
	}
	if _, err := s.dialResolver(t.Context(), "udp", "127.0.0.1:5353"); err == nil {
		t.Fatal("resolver dialed a non-53 port")
	}
}

// dnsMsg builds a response to name/type with one answer whose rdata is
// produced by rdata(offsetOfQuestionName).
func dnsMsg(name string, qtype uint16, rdata func(nameOff int) []byte) []byte {
	msg := dohMessage(name, qtype)
	msg[2], msg[7] = 0x81, 1    // response, ANCOUNT=1
	msg = append(msg, 0xc0, 12) // pointer to the question name
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 300)
	rd := rdata(12)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(rd)))
	return append(msg, rd...)
}

func TestParseDoH(t *testing.T) {
	cases := []struct {
		typ   uint16
		rdata []byte
		want  string
	}{
		{257, append([]byte{0, 5}, "issueletsencrypt.org"...), `0 issue "letsencrypt.org"`},
		{43, []byte{0x12, 0x34, 13, 2, 0xab, 0xcd}, "4660 13 2 ABCD"},
		{6, append(append([]byte{2, 'n', 's', 0xc0, 12, 0xc0, 12}, make([]byte, 19)...), 7), "ns.acme.com acme.com 0 0 0 0 7"},
		{16, []byte{3, 'v', '=', '1', 2, 'a', 'b'}, "v=1ab"},
		{1, []byte{1, 2, 3, 4}, "1.2.3.4"},
	}
	for _, c := range cases {
		var ans contracts.DNSAnswer
		if err := parseDoH(dnsMsg("acme.com", c.typ, func(int) []byte { return c.rdata }), c.typ, &ans); err != nil || len(ans.Records) != 1 || ans.Records[0] != c.want {
			t.Errorf("type %d: %v %q", c.typ, err, ans.Records)
		}
	}
	nx := dohMessage("acme.com", 1)
	nx[3] = 3
	var ans contracts.DNSAnswer
	if err := parseDoH(nx, 1, &ans); err != nil || !ans.NXDomain {
		t.Fatal("NXDOMAIN")
	}
	loop := dnsMsg("acme.com", 2, func(int) []byte { return []byte{0xc0, 0x00} })
	loop = append(loop[:12], 0xc0, 12) // self-referencing question name
	if err := parseDoH(loop, 2, &ans); err == nil {
		t.Fatal("compression loop accepted")
	}
}

// fakeMX scripts an SMTP server and records every command it receives.
func fakeMX(t *testing.T, conn net.Conn, rcpt func(addr string) string) *[]string {
	var cmds []string
	go func() {
		defer conn.Close()
		r := bufio.NewReader(conn)
		fmt.Fprint(conn, "220 mx.acme.com ESMTP\r\n")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			cmds = append(cmds, line)
			verb := strings.ToUpper(strings.Fields(line)[0])
			switch verb {
			case "EHLO":
				fmt.Fprint(conn, "250-mx.acme.com\r\n250 PIPELINING\r\n")
			case "RCPT":
				fmt.Fprint(conn, rcpt(line)+"\r\n")
			case "QUIT":
				fmt.Fprint(conn, "221 bye\r\n")
				return
			default:
				fmt.Fprint(conn, "250 ok\r\n")
			}
		}
	}()
	return &cmds
}

func TestSMTPConversation(t *testing.T) {
	client, server := net.Pipe()
	cmds := fakeMX(t, server, func(line string) string {
		switch {
		case strings.Contains(line, "jane@"):
			return "250 2.1.5 ok"
		case strings.Contains(line, "gone@"):
			return "550 5.1.1 user unknown"
		case strings.Contains(line, "pbl@"):
			return "550 5.7.1 Client host blocked using Spamhaus PBL"
		case strings.Contains(line, "m365@"):
			return "550 5.4.1 Recipient address rejected: Access denied. AS(201806281)"
		}
		return "451 4.7.1 try later"
	})
	s, _ := New(Options{Spec: spec(contracts.DirectedSpec{SMTP: true}), MaxRequests: 5})
	rcpts, err := recipients(contracts.SMTPProbe{Recipients: []string{"jane@acme.com", "gone@acme.com", "pbl@ACME.com", "m365@acme.com"}, CatchAllProbe: true}, "acme.com")
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.converse(client, "", rcpts, contracts.SMTPResult{Domain: "acme.com", MXHost: "mx.acme.com"})
	if err != nil {
		t.Fatal(err)
	}
	verdicts, reasons := map[string]string{}, map[string]string{}
	for _, r := range res.Recipients {
		local := strings.Split(r.Address, "@")[0]
		if r.Probe {
			local = "probe"
		}
		verdicts[local], reasons[local] = r.Verdict, r.Reason
		if r.Probe != strings.HasPrefix(r.Address, probePrefix) {
			t.Errorf("probe flag: %+v", r)
		}
	}
	if verdicts["jane"] != "accepted" || verdicts["gone"] != "rejected" || verdicts["pbl"] != "unknown" || verdicts["m365"] != "unknown" || len(verdicts) != 5 {
		t.Fatalf("verdicts %v", verdicts)
	}
	// One recipient's policy block or the probe's greylisting stays with
	// that recipient and never becomes the conversation's reason.
	if res.Reason != "" || reasons["jane"] != "" || reasons["gone"] != "" || reasons["pbl"] != "sender_ip_blocked" ||
		reasons["m365"] != "recipient_rejected_541" || reasons["probe"] != "greylisted" {
		t.Fatalf("reasons %v, conversation %q", reasons, res.Reason)
	}
	for _, c := range *cmds {
		verb := strings.ToUpper(strings.Fields(c)[0])
		if verb != "EHLO" && verb != "MAIL" && verb != "RCPT" && verb != "RSET" && verb != "QUIT" {
			t.Errorf("sent %q", c)
		}
		if verb == "MAIL" && !strings.HasPrefix(c, "MAIL FROM:<>") {
			t.Errorf("sender not null: %q", c)
		}
		if verb == "EHLO" && c != "EHLO localhost" {
			t.Errorf("HELO leaks a name: %q", c)
		}
	}
	if _, err := recipients(contracts.SMTPProbe{Recipients: []string{"x@other.com"}}, "acme.com"); err == nil {
		t.Fatal("foreign recipient accepted")
	}
}

func TestRcptVerdict(t *testing.T) {
	for _, c := range []struct {
		code            int
		enhanced, msg   string
		verdict, reason string
	}{
		{250, "", "", "accepted", ""},
		{550, "5.1.1", "no such user", "rejected", ""},
		{550, "5.1.0", "address rejected", "rejected", ""},
		{550, "", "mailbox unavailable", "rejected", ""},
		{554, "5.7.1", "denied", "unknown", "sender_ip_blocked"},
		{550, "", "rejected by policy", "unknown", "sender_ip_blocked"},
		{450, "4.2.0", "greylisted", "unknown", "greylisted"},
		{552, "5.2.2", "mailbox full", "unknown", ""},
		{550, "5.4.1", "Recipient address rejected: Access denied", "unknown", "recipient_rejected_541"},
		{554, "", "Relay access denied", "unknown", "recipient_rejected_541"},
	} {
		if v, r := rcptVerdict(c.code, c.enhanced, c.msg); v != c.verdict || r != c.reason {
			t.Errorf("%d %s %q: got %s/%s", c.code, c.enhanced, c.msg, v, r)
		}
	}
}

func TestProbeSMTPScope(t *testing.T) {
	s, _ := New(Options{Spec: spec(contracts.DirectedSpec{SMTP: true}), Input: contracts.Input{Args: map[string]any{"target": "jane@acme.com"}}, MaxRequests: 5})
	for _, d := range []string{"other.com", "127.0.0.1", "0x7f.1"} {
		if _, err := s.ProbeSMTP(t.Context(), contracts.SMTPProbe{Domain: d, Recipients: []string{"a@" + d}}); err == nil {
			t.Errorf("%s probed", d)
		}
	}
}

// F-02: credentials go only to fixed-class requests from a source that
// declares the exact origin, never to a directed URL on the same origin.
func TestCredentialsNeedDeclaringFixedSource(t *testing.T) {
	var mu sync.Mutex
	auth := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth[r.URL.Path] = r.Header.Get("Authorization") + "|" + r.UserAgent()
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	sp := spec(contracts.DirectedSpec{Scope: contracts.ScopeSeedOnly})
	sp.Sources = []contracts.SourceSpec{
		{ID: "github", Origins: []string{"https://api.github.com"}, Sends: []string{"q"}},
		{ID: "wild", Origins: []string{"https://*.github.com"}, Sends: []string{"q"}},
		{ID: "sec-edgar", Origins: []string{"https://www.sec.gov"}, Sends: []string{"q"}},
	}
	s := session(t, sp, "https://api.github.com/user", srv, publicIP)
	s.o.Config = config.Env{GitHubToken: "ghp_secret"}
	for _, r := range []contracts.HTTPRequest{
		{Source: "directed", URL: "https://api.github.com/user"},
		{URL: "https://api.github.com/anon"},
		{Source: "wild", URL: "https://api.github.com/wild"},
		{Source: "github", URL: "https://api.github.com/repos/x/y"},
		{Source: "directed", URL: "https://www.sec.gov/directed"},
	} {
		if _, err := s.Fetch(t.Context(), r); err != nil {
			t.Fatalf("%s %s: %v", r.Source, r.URL, err)
		}
	}
	for path, want := range map[string]string{
		"/user": "|" + uaDefault, "/anon": "|" + uaDefault, "/wild": "|" + uaDefault,
		"/repos/x/y": "Bearer ghp_secret|" + uaDefault, "/directed": "|" + uaDefault,
	} {
		if auth[path] != want {
			t.Errorf("%s: got %q, want %q", path, auth[path], want)
		}
	}
	// The SEC contact is still required, and sent, for the declaring source.
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "sec-edgar", URL: "https://www.sec.gov/x"}); contracts.ErrorFrom(err).Code != contracts.CodeConfig {
		t.Fatalf("sec without UA: %v", err)
	}
	s.o.Config.SECUserAgent = "Jane jane@example.org"
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "sec-edgar", URL: "https://www.sec.gov/y"}); err != nil || auth["/y"] != "|Jane jane@example.org" {
		t.Fatalf("sec UA: %v %q", err, auth["/y"])
	}
}

// F-03: concurrent reads can never overshoot the session budget or panic;
// the request that runs out gets a clean ErrTooLarge.
func TestSessionBudgetConcurrent(t *testing.T) {
	saved := sessionCap
	sessionCap = 1 << 20
	t.Cleanup(func() { sessionCap = saved })
	page := bytes.Repeat([]byte("x"), 300<<10)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(page) }))
	defer srv.Close()
	s := session(t, spec(contracts.DirectedSpec{}, "https://example.com"), "", srv, publicIP)
	var got atomic.Int64
	var tooLarge atomic.Int32
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 4 {
				resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: fmt.Sprintf("https://example.com/%d/%d", w, i)})
				switch kindOf(err) {
				case "":
				case contracts.ErrTooLarge:
					tooLarge.Add(1)
				default:
					t.Errorf("fetch: %v", err)
				}
				if resp != nil {
					got.Add(int64(len(resp.Body)))
				}
			}
		})
	}
	wg.Wait()
	sum := s.Summary()
	if s.bytesIn > sessionCap || sum.BytesIn > sessionCap || got.Load() > sessionCap || got.Load() != sum.BytesIn {
		t.Fatalf("budget overshot: bytesIn=%d summary=%d bodies=%d cap=%d", s.bytesIn, sum.BytesIn, got.Load(), sessionCap)
	}
	if tooLarge.Load() == 0 {
		t.Fatal("no request reported the exhausted budget")
	}
	// Once spent, a request is refused before it reaches the network.
	before := s.requests
	if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "src", URL: "https://example.com/after"}); kindOf(err) != contracts.ErrTooLarge || s.requests != before {
		t.Fatalf("spent budget: %v, requests %d -> %d", err, before, s.requests)
	}
}

// F-08: the loopback exemption belongs to the local class, not to any
// request whose host and port happen to match the backend.
func TestLoopbackOnlyForLocalClass(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "127.0.0.1" {
			hits.Add(1)
		}
		if r.Host == "acme.com" {
			http.Redirect(w, r, "http://127.0.0.1/", http.StatusFound)
			return
		}
		io.WriteString(w, "local")
	}))
	defer srv.Close()
	backend := &config.SearchBackend{Kind: config.SearchSearXNG, Origin: "http://127.0.0.1", Loopback: true}
	for _, target := range []string{"http://acme.com/", "http://127.0.0.1/"} {
		s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite, AllowHTTP: true}), target, srv, publicIP)
		s.o.Config.Search, s.local = backend, backend
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "directed", URL: target}); err == nil {
			t.Errorf("%s: directed request reached the local backend", target)
		}
		if resp, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "local", URL: "http://127.0.0.1/search"}); err != nil || string(resp.Body) != "local" {
			t.Errorf("local request: %v", err)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("backend hits %d, want only the 2 local requests", hits.Load())
	}
	s := session(t, spec(contracts.DirectedSpec{}), "", srv, publicIP)
	s.local = backend
	ctx := context.WithValue(t.Context(), classKey{}, contracts.ClassDirected)
	if _, err := s.dialHTTP(ctx, "tcp", "127.0.0.1:80"); !errors.As(err, new(errBlocked)) {
		t.Fatalf("directed dial to backend: %v", err)
	}
}

// F-09: one redirect must not widen directed scope to a TLD.
func TestRedirectCannotSeedTLD(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "acme.com":
			http.Redirect(w, r, "http://com/", http.StatusFound)
		case "www.acme.com":
			http.Redirect(w, r, "http://www.com/", http.StatusFound)
		case "ip.acme.com":
			http.Redirect(w, r, "http://93.184.215.14/", http.StatusFound)
		default:
			io.WriteString(w, r.Host)
		}
	}))
	defer srv.Close()
	for _, target := range []string{"http://acme.com/", "http://www.acme.com/", "http://ip.acme.com/"} {
		s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite, AllowHTTP: true}), target, srv, publicIP)
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: "directed", URL: target}); kindOf(err) != contracts.ErrScope {
			t.Errorf("%s: want scope error, got %v", target, err)
		}
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "http://evil.com/"}); kindOf(err) != contracts.ErrScope {
			t.Errorf("%s: scope widened to evil.com: %v", target, err)
		}
		if len(s.seeds) != 1 {
			t.Errorf("%s: seeds %v", target, s.seeds)
		}
	}
	s, _ := New(Options{Spec: spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite}), MaxRequests: 1})
	for host, want := range map[string]bool{"com": false, "localhost": false, "www.com": false, "1.2.3.4": true, "::1": true} {
		if got := s.addSeed(host, false); got != want {
			t.Errorf("addSeed(%q) = %v", host, got)
		}
	}
	if s.addSeed("1.2.3.4", true) {
		t.Error("a redirect seeded an address")
	}
}

// F-05: no MX and no A/AAAA means the domain cannot receive mail.
func TestSMTPNoMailHost(t *testing.T) {
	port25DownUntil.Store(0)
	notFound := &net.DNSError{Err: "no such host", IsNotFound: true}
	s, _ := New(Options{Spec: spec(contracts.DirectedSpec{SMTP: true}), Input: contracts.Input{Args: map[string]any{"target": "jane@nowhere-at-all.com"}}, MaxRequests: 5})
	s.lookupMX = func(context.Context, string) ([]*net.MX, error) { return nil, notFound }
	s.lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, notFound }
	s.connect = func(context.Context, string, string) (net.Conn, error) { t.Fatal("dialed"); return nil, nil }
	res, err := s.ProbeSMTP(t.Context(), contracts.SMTPProbe{Domain: "nowhere-at-all.com", Recipients: []string{"jane@nowhere-at-all.com"}})
	if err != nil || res.Reason != "no_mail_host" || len(res.Recipients) != 1 || res.Recipients[0].Reason != "no_mail_host" {
		t.Fatalf("got %+v, %v", res, err)
	}
	// A transient resolver failure is not proof the domain is gone.
	s.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	}
	if res, _ := s.ProbeSMTP(t.Context(), contracts.SMTPProbe{Domain: "nowhere-at-all.com", Recipients: []string{"jane@nowhere-at-all.com"}}); res.Reason != "smtp_unreachable" {
		t.Fatalf("SERVFAIL: %q", res.Reason)
	}
}

// F-10: a refused connection never disables SMTP; timeouts on every MX do,
// and only for port25TTL.
func TestPort25DownOnlyOnTimeout(t *testing.T) {
	port25DownUntil.Store(0)
	t.Cleanup(func() { port25DownUntil.Store(0) })
	var dialErr error
	s, _ := New(Options{Spec: spec(contracts.DirectedSpec{SMTP: true}), Input: contracts.Input{Args: map[string]any{"target": "jane@acme.com"}}, MaxRequests: 10})
	s.lookupMX = func(context.Context, string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mx.acme.com.", Pref: 10}}, nil
	}
	s.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(publicIP)}, nil
	}
	s.connect = func(context.Context, string, string) (net.Conn, error) { return nil, dialErr }
	probe := contracts.SMTPProbe{Domain: "acme.com", Recipients: []string{"jane@acme.com"}}
	dialErr = &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	if res, _ := s.ProbeSMTP(t.Context(), probe); res.Reason != "smtp_unreachable" || port25Down() {
		t.Fatalf("refusal: %q down=%v", res.Reason, port25Down())
	}
	dialErr = &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}
	start := time.Now()
	if res, _ := s.ProbeSMTP(t.Context(), probe); res.Reason != "smtp_unreachable" || !port25Down() {
		t.Fatalf("timeout: %q down=%v", res.Reason, port25Down())
	}
	if until := time.Unix(0, port25DownUntil.Load()); until.Before(start.Add(port25TTL)) || until.After(time.Now().Add(port25TTL)) {
		t.Fatalf("TTL: %v", until.Sub(start))
	}
	port25DownUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if port25Down() {
		t.Fatal("flag did not expire")
	}
}

func TestAdmission(t *testing.T) {
	// Channels created inside the bubble let Wait observe blocked sends.
	slots, table, gap := globalSlots, hosts, hostGap
	defer func() { globalSlots, hosts, hostGap = slots, table, gap }()
	synctest.Test(t, func(t *testing.T) {
		globalSlots = make(chan struct{}, globalConcurrent)
		hosts = make(map[string]*hostState)
		hostGap = 250 * time.Millisecond
		hold := func(host string, local bool) func() {
			t.Helper()
			release, err := acquire(t.Context(), host, local)
			if err != nil {
				t.Fatal(err)
			}
			return release
		}
		// One active, one pacing, the rest waiting for a host permit.
		first := hold("busy", false)
		next := hosts["busy"].next
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var wg sync.WaitGroup
		queue := func(host string) {
			wg.Go(func() {
				release, err := acquire(ctx, host, false)
				if release != nil {
					release()
				}
				if err != context.Canceled {
					t.Errorf("%s: want cancellation, got %v", host, err)
				}
			})
		}
		for range globalConcurrent {
			queue("busy")
		}
		synctest.Wait()
		if len(globalSlots) != 1 || len(hosts["busy"].slots) != perHost {
			t.Fatal("busy host consumed unrelated capacity")
		}
		hold("other", false)()
		var held []func()
		for i := range globalConcurrent - 1 {
			held = append(held, hold(fmt.Sprint(i), true))
		}
		queue("global")
		synctest.Wait()
		cancel()
		wg.Wait()
		if !hosts["busy"].next.Equal(next) || !hosts["global"].next.IsZero() {
			t.Fatal("cancellation reserved a pacing gap")
		}
		// Both waiters see a free host, but neither can commit yet.
		starts := make(chan time.Time, 2)
		for range 2 {
			wg.Go(func() {
				release, err := acquire(t.Context(), "race", false)
				starts <- time.Now()
				if err != nil {
					t.Error(err)
					return
				}
				release()
			})
		}
		synctest.Wait()
		if len(hosts["race"].slots) != 2 || !hosts["race"].next.IsZero() {
			t.Fatal("global waiters did not hold just the host slots")
		}
		time.Sleep(2 * hostGap)
		first()
		for _, release := range held {
			release()
		}
		a, b := <-starts, <-starts
		wg.Wait()
		if b.Sub(a) != hostGap {
			t.Fatalf("admission spacing: %s", b.Sub(a))
		}
		// Cancellation must win even when both channel sends are ready.
		for range 20 {
			queue("canceled")
		}
		wg.Wait()
		if !hosts["canceled"].next.IsZero() {
			t.Fatal("admitted a pre-canceled request")
		}
		if len(globalSlots) != 0 {
			t.Fatal("leaked global permit")
		}
		for host, h := range hosts {
			if h.users != 0 || len(h.slots) != 0 {
				t.Fatalf("%s: users=%d slots=%d", host, h.users, len(h.slots))
			}
		}
	})
}

// F-11: the per-host table stays bounded and never evicts a host in use.
func TestHostTableBounded(t *testing.T) {
	held, err := acquire(t.Context(), "held.example", false)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 * maxHosts {
		release, err := acquire(t.Context(), fmt.Sprintf("h%d.example", i), false)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	hostMu.Lock()
	n, ok := len(hosts), hosts["held.example"] != nil
	hostMu.Unlock()
	if n > maxHosts+1 || !ok {
		t.Fatalf("hosts=%d held=%v", n, ok)
	}
	held()
}

// F-11: shared flights are keyed by source and survive one caller leaving.
func TestFlightIsolation(t *testing.T) {
	var hits atomic.Int32
	arrived, release := make(chan struct{}, 4), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		arrived <- struct{}{}
		if r.URL.Path == "/slow" {
			<-release
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock() // Release the handler before Close waits for it, even on a failed assertion.
	sp := spec(contracts.DirectedSpec{}, "https://example.com")
	sp.Sources = append(sp.Sources, contracts.SourceSpec{ID: "other", Origins: []string{"https://example.com"}, Sends: []string{"q"}})
	s := session(t, sp, "", srv, publicIP)
	req := contracts.HTTPRequest{Source: "src", URL: "https://example.com/slow"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ctxA, cancelA := context.WithCancel(ctx)
	defer cancelA()
	errA := make(chan error, 1)
	go func() { _, err := s.Fetch(ctxA, req); errA <- err }()
	select {
	case <-arrived:
	case err := <-errA:
		t.Fatalf("first fetch ended before reaching the handler: %v", err)
	case <-ctx.Done():
		t.Fatal("first fetch never reached the handler")
	}
	errB := make(chan error, 1)
	go func() { _, err := s.Fetch(ctx, req); errB <- err }()
	for {
		s.mu.Lock()
		n := 0
		for _, f := range s.httpCache {
			n = f.waiters
		}
		s.mu.Unlock()
		if n == 2 {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("second fetch did not join the first: %d waiters", n)
		}
		time.Sleep(time.Millisecond)
	}
	cancelA()
	if err := <-errA; kindOf(err) != contracts.ErrTimeout {
		t.Fatalf("canceled caller: %v", err)
	}
	unblock()
	if err := <-errB; err != nil {
		t.Fatalf("other caller inherited the cancellation: %v", err)
	}
	for _, src := range []string{"src", "other"} {
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{Source: src, URL: "https://example.com/fast"}); err != nil {
			t.Fatal(err)
		}
	}
	if hits.Load() != 3 {
		t.Fatalf("hits %d: want 1 shared slow request and 1 per source", hits.Load())
	}
}
