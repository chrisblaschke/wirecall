// Package transport implements contracts.Net: the only code in wirecall that
// opens network connections. A Session serves one command and enforces the
// four destination classes, SSRF checks, request and byte caps, pacing and
// the --trace-net trace.
//
// File map:
//   - session.go  Options, New, scope state, Summary, Close
//   - http.go     Fetch: classification, redirects, body caps
//   - flight.go   per-session HTTP and DNS request sharing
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
	ipCache   flights[string, []netip.Addr]
	dnsCache  flights[contracts.DNSQuery, contracts.DNSAnswer]
	corpus    []string // fixed response text, kept only when discovery is allowed
	seen      map[string]bool
	discLeft  int
	httpCache flights[httpKey, *contracts.HTTPResponse]
	trace     []contracts.NetEvent
	summary   contracts.NetworkSummary
}

// New opens a session for one command run.
func New(o Options) (*Session, error) {
	s := &Session{
		o: o, fixed: map[string][]string{},
		seeds: map[string]bool{}, chainUsed: map[string]bool{}, dnsNames: map[string]bool{},
		dnsIPs: map[string]bool{}, seen: map[string]bool{},
		ipCache:   make(flights[string, []netip.Addr]),
		dnsCache:  make(flights[contracts.DNSQuery, contracts.DNSAnswer]),
		httpCache: make(flights[httpKey, *contracts.HTTPResponse]),
	}
	for _, src := range o.Spec.Sources {
		s.fixed[src.ID] = src.Origins
		s.all = append(s.all, src.Origins...)
	}
	if !o.MCP {
		s.local = o.Config.Search
	}
	for _, arg := range o.Spec.Args {
		if arg.Target != contracts.TargetNone {
			for _, v := range o.Input.List(arg.Name) {
				if h := seedHost(v); h != "" {
					s.addSeed(h, false)
				}
			}
		}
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
// A public suffix cannot be a seed, and a redirect cannot seed an address.
// Caller holds mu (or owns s exclusively).
func (s *Session) addSeed(host string, learned bool) bool {
	root := site(host)
	if root == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); learned && err == nil {
		return false
	}
	if s.o.Spec.Directed.Scope == contracts.ScopeSameSite {
		host = root
	}
	s.seeds[host] = true
	return true
}

// seedFor keeps seed_only HTTP requests exact.
func (s *Session) seedFor(host string) string {
	if s.o.Spec.Directed.Scope == contracts.ScopeSameSite {
		return s.siteSeedFor(host)
	}
	if s.seeds[host] {
		return host
	}
	return ""
}

// siteSeedFor picks the most specific matching seed so overlapping targets
// have deterministic first-redirect budgets. Caller holds mu.
func (s *Session) siteSeedFor(host string) string {
	// Walk label boundaries from most to least specific instead of scanning
	// the entire seed map for every lookup.
	for seed := host; seed != ""; _, seed, _ = strings.Cut(seed, ".") {
		if s.seeds[seed] && (seed == host || withinSite(host, seed)) {
			return seed
		}
	}
	return ""
}

// dnsInScope: seed sites and their subdomains, plus names learned from
// earlier answers (MX, CNAME, NS and SRV targets).
func (s *Session) dnsInScope(name string) bool {
	return s.dnsNames[name] || s.siteSeedFor(name) != ""
}

// take charges one request. Record refusals after releasing mu: the
// trace acquires the same lock.
func (s *Session) take(ev contracts.NetEvent) error {
	s.mu.Lock()
	var msg string
	kind := contracts.ErrScope
	switch {
	case ev.Kind == contracts.EventHTTP && s.bytesIn >= sessionCap:
		kind, msg = contracts.ErrTooLarge, "session byte budget exhausted"
	case s.closed:
		msg = "session closed"
	case s.requests >= s.o.MaxRequests:
		msg = "request cap reached (--max-requests)"
	default:
		s.requests++
	}
	s.mu.Unlock()
	if msg != "" {
		return s.refuse(kind, ev, msg)
	}
	return nil
}

// Close ends the session. Summary stays valid.
func (s *Session) Close() error {
	s.mu.Lock()
	s.closed = true
	clear(s.httpCache)
	clear(s.ipCache)
	clear(s.dnsCache)
	s.mu.Unlock()
	s.client.CloseIdleConnections()
	return nil
}
