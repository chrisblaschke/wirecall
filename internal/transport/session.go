// Package transport implements contracts.Net: the only code in wirecall that
// opens network connections. A Session serves one command and enforces the
// four destination classes, SSRF checks, request and byte caps, pacing and
// the --trace-net trace.
//
// File map:
//   - session.go  Options, New, scope state, Summary, Close
//   - http.go     Fetch: classification, redirects, body caps
//   - dial.go     the dial chokepoint, concurrency and pacing
//   - dns.go      Resolve over the pure-Go resolver, plus DoH
//   - smtp.go     ProbeSMTP (EHLO, MAIL FROM:<>, RCPT, RSET, QUIT only)
//   - creds.go    header allowlist, User-Agent and origin-pinned credentials
//   - trace.go    NetEvent recording and the network summary
//   - ssrf.go     address policy and host normalization; idna.go punycode
package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Options mirrors app.SessionOptions field for field, so app converts with
// transport.Options(o) and any drift fails to compile.
type Options struct {
	Command     string
	Spec        contracts.EngineSpec
	Input       contracts.Input
	Config      config.Env
	MaxRequests int
	TraceNet    bool
	OnEvent     func(contracts.NetEvent)
	MCP         bool
}

// Byte caps, measured after decompression.
const (
	directedCap = 10 << 20
	fixedCap    = 25 << 20
)

// sessionCap bounds all response bytes in one session; a var so tests can
// exhaust it cheaply.
var sessionCap int64 = 128 << 20

// Session implements contracts.Net. It is safe for concurrent use.
type Session struct {
	o        Options
	fixed    map[string][]string // source ID -> origins
	all      []string            // every fixed origin
	local    *config.SearchBackend
	client   *http.Client
	resolver *net.Resolver

	// Test seams; nil in production.
	lookup   func(ctx context.Context, host string) ([]netip.Addr, error)
	lookupMX func(ctx context.Context, domain string) ([]*net.MX, error)
	connect  func(ctx context.Context, network, addr string) (net.Conn, error)

	mu        sync.Mutex
	closed    bool
	requests  int
	bytesIn   int64
	seeds     map[string]bool // directed scope: exact hosts or sites
	chainUsed map[string]bool // seeds whose first redirect chain has run
	dnsNames  map[string]bool // MX/CNAME/NS/SRV targets seen this session
	dnsIPs    map[string]bool // addresses seen, for PTR
	ipCache   map[string][]netip.Addr
	corpus    []string // fixed response text, kept only when discovery is allowed
	seen      map[string]bool
	discLeft  int
	flights   map[string]*flight
	trace     []contracts.NetEvent
	summary   contracts.NetworkSummary
}

// New opens a session for one command run.
func New(o Options) (*Session, error) {
	s := &Session{
		o: o, fixed: map[string][]string{},
		seeds: map[string]bool{}, chainUsed: map[string]bool{}, dnsNames: map[string]bool{},
		dnsIPs: map[string]bool{}, ipCache: map[string][]netip.Addr{}, seen: map[string]bool{},
		flights: map[string]*flight{},
	}
	for _, src := range o.Spec.Sources {
		s.fixed[src.ID] = src.Origins
		s.all = append(s.all, src.Origins...)
	}
	if !o.MCP {
		s.local = o.Config.Search
	}
	for _, h := range seedsFrom(o.Spec, o.Input) {
		s.addSeed(h, false)
	}
	s.discLeft = o.Spec.Directed.MaxDiscovered
	if o.Input.Read > 0 {
		s.discLeft = min(s.discLeft, o.Input.Read)
	}
	s.resolver = &net.Resolver{PreferGo: true, Dial: s.dialResolver}
	s.client = &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            s.dialHTTP,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  requestTimeout,
			ForceAttemptHTTP2:      true,
			DisableCompression:     true, // gzip is requested and capped by hand
			MaxConnsPerHost:        perHost,
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: 1 << 20,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return s, nil
}

// addSeed adds a host to directed scope. Same-site scope stores the site.
// A single-label host (a TLD such as "com", or "localhost") is never a
// seed: same-site scope would admit every name under it. A seed learned
// from a redirect must also be a name, not an address. It reports whether
// the host was added. Caller holds mu (or owns s exclusively).
func (s *Session) addSeed(host string, learned bool) bool {
	_, ipErr := netip.ParseAddr(host)
	if ipErr == nil && learned {
		return false
	}
	if s.o.Spec.Directed.Scope == contracts.ScopeSameSite {
		host = site(host)
	}
	if ipErr != nil && !strings.Contains(host, ".") {
		return false
	}
	s.seeds[host] = true
	return true
}

// seedFor returns the seed that puts host in directed scope, or "".
func (s *Session) seedFor(host string) string {
	for seed := range s.seeds {
		if host == seed || (s.o.Spec.Directed.Scope == contracts.ScopeSameSite && withinSite(host, seed)) {
			return seed
		}
	}
	return ""
}

// dnsInScope: seed sites and their subdomains, plus names learned from
// earlier answers (MX, CNAME, NS and SRV targets).
func (s *Session) dnsInScope(name string) bool {
	if s.dnsNames[name] {
		return true
	}
	for seed := range s.seeds {
		if withinSite(name, site(seed)) {
			return true
		}
	}
	return false
}

// take charges one request against MaxRequests.
func (s *Session) take() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return &contracts.NetError{Kind: contracts.ErrScope, Msg: "session closed"}
	}
	if s.requests >= s.o.MaxRequests {
		return &contracts.NetError{Kind: contracts.ErrScope, Msg: "request cap reached (--max-requests)"}
	}
	s.requests++
	return nil
}

// Close ends the session. Summary stays valid.
func (s *Session) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.client.CloseIdleConnections()
	return nil
}
