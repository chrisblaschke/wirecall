package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

const (
	globalConcurrent = 6
	perHost          = 2
	dialTimeout      = 10 * time.Second
	requestTimeout   = 30 * time.Second
)

// hostGap is the minimum spacing between request starts to one host.
var hostGap = 250 * time.Millisecond

// maxHosts bounds the per-host table in a long-running MCP server. Idle
// hosts whose pacing gap has passed are evicted once it is exceeded; a
// fresh entry for them behaves exactly like the evicted one.
const maxHosts = 512

// hostState is one host's concurrency slots and pacing. users counts
// callers between acquire and release, so a host in use is never evicted.
type hostState struct {
	slots chan struct{}
	next  time.Time
	users int
}

var (
	globalSlots = make(chan struct{}, globalConcurrent)
	hostMu      sync.Mutex
	hosts       = map[string]*hostState{}
)

// acquire waits for a host slot and its pacing gap before taking a global
// slot. These limits are process-wide so concurrent MCP calls share them.
func acquire(ctx context.Context, host string, local bool) (release func(), err error) {
	hostMu.Lock()
	h := hosts[host]
	if h == nil {
		if len(hosts) >= maxHosts {
			evictIdle(time.Now())
		}
		h = &hostState{slots: make(chan struct{}, perHost)}
		hosts[host] = h
	}
	h.users++
	hostMu.Unlock()
	leave := func() {
		hostMu.Lock()
		h.users--
		hostMu.Unlock()
	}
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
	dropHost := func() { <-h.slots; leave() }
	release = func() { <-globalSlots; dropHost() }
waitForSlot:
	for ctx.Err() == nil {
		if !local {
			hostMu.Lock()
			wait := time.Until(h.next)
			hostMu.Unlock()
			if wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					break waitForSlot
				}
			}
		}
		select {
		case globalSlots <- struct{}{}:
		case <-ctx.Done():
			break waitForSlot
		}

		// A peer may have started while we waited. Only reserve the gap
		// when we can actually start, with both permits in hand.
		hostMu.Lock()
		now := time.Now()
		if ctx.Err() == nil && (local || !now.Before(h.next)) {
			if !local {
				h.next = now.Add(hostGap)
			}
			hostMu.Unlock()
			return release, nil
		}
		hostMu.Unlock()
		<-globalSlots
	}
	dropHost()
	return nil, ctx.Err()
}

// evictIdle drops hosts nobody holds whose pacing gap has passed. Caller
// holds hostMu.
func evictIdle(now time.Time) {
	for name, h := range hosts {
		if h.users == 0 && !h.next.After(now) {
			delete(hosts, name)
		}
	}
}

// noHostError marks a name with no A or AAAA records (NXDOMAIN or NODATA).
// It unwraps to the NetError callers report.
type noHostError struct{ *contracts.NetError }

func (e noHostError) Unwrap() error { return e.NetError }

// errBlocked marks a dial refused by address policy.
type errBlocked struct{ msg string }

func (e errBlocked) Error() string { return e.msg }

// ips resolves host once per session and records the lookup. IP literals
// are returned as is.
func (s *Session) ips(ctx context.Context, class, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	return s.ipCache.do(ctx, s, host, func(ctx context.Context) ([]netip.Addr, error) {
		return s.lookupIPs(ctx, class, host)
	}, nil)
}

func (s *Session) lookupIPs(ctx context.Context, class, host string) ([]netip.Addr, error) {
	start := time.Now()
	var addrs []netip.Addr
	var err error
	if s.lookup != nil {
		addrs, err = s.lookup(ctx, host)
	} else {
		addrs, err = s.resolver.LookupNetIP(ctx, "ip", host)
	}
	s.record(contracts.NetEvent{Kind: contracts.EventDNS, Class: class, QType: "A/AAAA", Name: host, Answers: len(addrs), DurationMs: since(start)})
	var dnsErr *net.DNSError
	switch {
	case err == nil && len(addrs) == 0, errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return nil, noHostError{&contracts.NetError{Kind: contracts.ErrUnreachable, Msg: "no addresses for " + host}}
	case err != nil:
		return nil, &contracts.NetError{Kind: contracts.ErrUnreachable, Msg: "cannot resolve " + host}
	}
	return addrs, nil
}

// dialChecked is the single dial chokepoint for HTTP and SMTP. It resolves
// once, refuses the whole host if any address is non-public (loopback only
// for the configured local backend), then dials the checked IP literals so
// a second lookup cannot rebind the name.
func (s *Session) dialChecked(ctx context.Context, class, network, host string, port int, loopback bool) (net.Conn, error) {
	addrs, err := s.ips(ctx, class, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range addrs {
		ok := permitted(ip)
		if loopback {
			ok = ip.Zone() == "" && ip.Unmap().IsLoopback()
		}
		if !ok {
			return nil, errBlocked{"address of " + host + " is not public"}
		}
	}
	d := net.Dialer{Timeout: dialTimeout}
	for _, ip := range addrs {
		addr := net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port))
		var conn net.Conn
		if s.connect != nil {
			conn, err = s.connect(ctx, network, addr)
		} else {
			conn, err = d.DialContext(ctx, network, addr)
		}
		if err == nil {
			return conn, nil
		}
		// A failed attempt may still have sent a SYN; keep the trace complete.
		kind := contracts.EventHTTP
		if port == 25 {
			kind = contracts.EventSMTP
		}
		s.record(contracts.NetEvent{Kind: kind, Class: class, Name: host, IP: ip.Unmap().String(), Port: port, Reason: "connect failed"})
	}
	return nil, err
}

// dialHTTP adapts dialChecked for http.Transport. Loopback is allowed only
// for a local-class request to the exact host and port of the local search
// backend, never for a directed or discovered hop that lands there.
func (s *Session) dialHTTP(ctx context.Context, network, addr string) (net.Conn, error) {
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errBlocked{"invalid address"}
	}
	port, _ := strconv.Atoi(p)
	class, _ := ctx.Value(classKey{}).(string)
	loopback := false
	if class == contracts.ClassLocal && s.local != nil && s.local.Loopback {
		if t, err := parseTarget(s.local.Origin); err == nil && t.host == host && t.port == port {
			loopback = true
		}
	}
	return s.dialChecked(ctx, class, network, host, port, loopback)
}

type classKey struct{}

// dialResolver is the only way the pure-Go resolver reaches a nameserver:
// port 53 only, and every dial is traced.
func (s *Session) dialResolver(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "53" {
		s.record(contracts.NetEvent{Kind: contracts.EventResolver, Blocked: true, Reason: "nameserver port must be 53"})
		return nil, errors.New("resolver dial refused")
	}
	s.record(contracts.NetEvent{Kind: contracts.EventResolver, IP: host, Port: 53, Method: network})
	d := net.Dialer{Timeout: dialTimeout}
	return d.DialContext(ctx, network, address)
}

func since(t time.Time) int64 { return time.Since(t).Milliseconds() }
