package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"time"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// flight shares one in-progress or completed GET within a session. It runs
// on a context detached from any single caller and is canceled only when
// every caller waiting on it has given up.
type flight struct {
	done    chan struct{}
	resp    *contracts.HTTPResponse
	err     error
	waiters int
	cancel  context.CancelFunc
}

// Fetch performs one request with redirects. Identical GETs from the same
// source and class share a single network request; only successful
// responses stay cached.
func (s *Session) Fetch(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
	r.Method = strings.ToUpper(r.Method)
	if r.Method == "" {
		r.Method = http.MethodGet
	}
	if r.Method != http.MethodGet || len(r.Body) > 0 {
		return s.fetch(ctx, r)
	}
	// Source and class decide credentials and redirect policy, so they are
	// part of the key. Directed and discovered share "" here: neither class
	// carries credentials and both are decided per session state in fetch.
	class := ""
	if t, err := parseTarget(r.URL); err == nil {
		if rt, ok := s.staticRoute(t, r.Source); ok {
			class = rt.class
		}
	}
	key := strings.Join([]string{r.Source, class, r.URL, string(r.UA), r.Header["Accept"], r.Header["Accept-Language"], strconv.FormatInt(r.MaxBytes, 10)}, "\x00")
	s.mu.Lock()
	f, ok := s.flights[key]
	if !ok {
		fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight{done: make(chan struct{}), cancel: cancel}
		s.flights[key] = f
		go s.fly(fctx, key, f, r)
	}
	f.waiters++
	s.mu.Unlock()
	select {
	case <-f.done:
	case <-ctx.Done():
		s.mu.Lock()
		f.waiters--
		select {
		case <-f.done: // finished meanwhile: keep the cached result
		default:
			if f.waiters == 0 {
				f.cancel()
				if s.flights[key] == f {
					delete(s.flights, key)
				}
			}
		}
		s.mu.Unlock()
		return nil, &contracts.NetError{Kind: contracts.ErrTimeout, Msg: "request canceled"}
	}
	if f.resp == nil {
		return nil, f.err
	}
	cp := *f.resp
	return &cp, f.err
}

// fly runs one shared request. A panic becomes an error for every waiter
// instead of killing the process from a goroutine no caller can recover.
func (s *Session) fly(ctx context.Context, key string, f *flight, r contracts.HTTPRequest) {
	defer func() {
		if p := recover(); p != nil {
			f.resp, f.err = nil, &contracts.NetError{Kind: contracts.ErrUnreachable, Msg: fmt.Sprintf("internal transport error: %v", p)}
		}
		f.cancel()
		s.mu.Lock()
		if f.err != nil && s.flights[key] == f {
			delete(s.flights, key)
		}
		s.mu.Unlock()
		close(f.done)
	}()
	f.resp, f.err = s.fetch(ctx, r)
}

// route is the policy for one Fetch: its class, the origins a fixed source
// may redirect within, and whether a directed seed's first chain may leave.
type route struct {
	class    string
	origins  []string
	maxHops  int
	site     string // discovered: redirects stay on this site
	mayLeave bool
}

func (s *Session) fetch(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
	ev := contracts.NetEvent{Source: r.Source, Method: r.Method}
	t, err := parseTarget(r.URL)
	if err != nil {
		kind := contracts.ErrScope
		if errors.Is(err, errNumericHost) {
			kind = contracts.ErrBlocked
		}
		return nil, s.refuse(kind, ev, "invalid destination: "+err.Error())
	}
	rt, err := s.classify(t, r)
	if err != nil {
		return nil, err
	}
	limit := int64(directedCap)
	if rt.class == contracts.ClassFixed {
		limit = fixedCap
	}
	if r.MaxBytes > 0 {
		limit = min(limit, r.MaxBytes)
	}
	var redirects []string
	method, body := r.Method, r.Body
	for hop := 0; ; hop++ {
		resp, err := s.do(ctx, rt.class, r, method, body, t, limit)
		if err != nil {
			return resp, err
		}
		loc := resp.Get("Location")
		if resp.Status < 300 || resp.Status > 399 || resp.Status == 304 || loc == "" {
			resp.Redirects = redirects
			return resp, statusError(resp)
		}
		next, err := t.u.Parse(loc)
		if err != nil {
			return nil, s.refuse(contracts.ErrScope, ev, "invalid redirect location")
		}
		nt, err := parseTarget(next.String())
		if err == nil && hop+1 > rt.maxHops {
			err = errors.New("too many redirects")
		}
		if err == nil {
			err = s.followable(&rt, nt)
		}
		if err != nil {
			ev.Class, ev.Origin = rt.class, nt.origin
			if nt.u != nil {
				ev.Path = tracePath(nt.u)
			}
			return nil, s.refuse(contracts.ErrScope, ev, "redirect refused: "+err.Error())
		}
		redirects = append(redirects, t.u.String())
		if resp.Status == 303 || ((resp.Status == 301 || resp.Status == 302) && method == http.MethodPost) {
			method, body = http.MethodGet, nil
		}
		t = nt
	}
}

// localSource is the Source engines use for the configured search backend.
const localSource = "local"

// staticRoute admits t as local or fixed. Both depend only on the
// session's options, never on its state. Only the backend adapter's own
// requests are local: a scraped, discovered or redirected URL that happens
// to name the backend's origin is not.
func (s *Session) staticRoute(t target, source string) (route, bool) {
	if s.local != nil && source == localSource && t.origin == s.local.Origin {
		return route{class: contracts.ClassLocal, maxHops: 3}, true
	}
	origins, named := s.fixed[source]
	if !named {
		origins = s.all
	}
	if anyOrigin(origins, t) {
		return route{class: contracts.ClassFixed, origins: origins, maxHops: 3}, true
	}
	return route{}, false
}

// classify assigns the first destination class that admits t.
func (s *Session) classify(t target, r contracts.HTTPRequest) (route, error) {
	if rt, ok := s.staticRoute(t, r.Source); ok {
		return rt, nil
	}
	s.mu.Lock()
	rt, msg := s.classifyLocked(t, r)
	s.mu.Unlock()
	if msg != "" {
		ev := contracts.NetEvent{Class: rt.class, Source: r.Source, Method: r.Method, Origin: t.origin, Path: tracePath(t.u)}
		return route{}, s.refuse(contracts.ErrScope, ev, msg)
	}
	return rt, nil
}

// classifyLocked handles the stateful classes: directed seeds and
// discovered URLs. Caller holds mu.
func (s *Session) classifyLocked(t target, r contracts.HTTPRequest) (route, string) {
	safeMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
	okPort := t.defaultPort(s.o.Spec.Directed.AllowHTTP)
	if seed := s.seedFor(t.host); seed != "" && okPort && s.o.Spec.Directed.Scope != contracts.ScopeNone {
		if !safeMethod {
			return route{class: contracts.ClassDirected}, "directed requests are GET or HEAD only"
		}
		first := !s.chainUsed[seed]
		s.chainUsed[seed] = true
		return route{class: contracts.ClassDirected, maxHops: 5, mayLeave: first}, ""
	}
	key := t.u.String()
	if okPort && safeMethod && (s.seen[key] || s.discovered(r.URL)) {
		if !s.seen[key] {
			s.discLeft--
			s.seen[key] = true
		}
		return route{class: contracts.ClassDiscovered, maxHops: 5, site: site(t.host)}, ""
	}
	return route{}, "destination outside this command's scope"
}

// discovered reports whether raw appeared in an earlier fixed response and
// budget remains. Caller holds mu.
func (s *Session) discovered(raw string) bool {
	if s.discLeft <= 0 {
		return false
	}
	decoded := percentDecode(raw)
	for _, text := range s.corpus {
		if observedIn(text, raw) || (decoded != raw && observedIn(text, decoded)) {
			return true
		}
	}
	return false
}

// followable applies the per-class redirect rules to the next hop.
func (s *Session) followable(rt *route, t target) error {
	switch rt.class {
	case contracts.ClassLocal:
		if t.origin != s.local.Origin {
			return errors.New("local backend redirected elsewhere")
		}
	case contracts.ClassFixed:
		if !anyOrigin(rt.origins, t) {
			return errors.New("outside the source's origins")
		}
	case contracts.ClassDirected, contracts.ClassDiscovered:
		if !t.defaultPort(s.o.Spec.Directed.AllowHTTP) {
			return errors.New("scheme or port not allowed")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if rt.class == contracts.ClassDiscovered && withinSite(t.host, rt.site) {
			return nil
		}
		if s.seedFor(t.host) != "" && rt.class == contracts.ClassDirected {
			return nil
		}
		if !rt.mayLeave {
			return errors.New("left the target's site")
		}
		// The seed's own first redirect chain defines where the target lives,
		// but never a whole TLD or a bare address.
		if !s.addSeed(t.host, true) {
			return errors.New("redirect target cannot define scope")
		}
	}
	return nil
}

// do sends one hop and reads its body under the caps.
func (s *Session) do(ctx context.Context, class string, r contracts.HTTPRequest, method string, body []byte, t target, limit int64) (*contracts.HTTPResponse, error) {
	ev := contracts.NetEvent{Kind: contracts.EventHTTP, Class: class, Source: r.Source, Method: method,
		Origin: t.origin, Path: tracePath(t.u), Port: t.port, BytesSent: int64(len(body))}
	s.mu.Lock()
	spent := s.bytesIn >= sessionCap
	s.mu.Unlock()
	if spent {
		return nil, s.refuse(contracts.ErrTooLarge, ev, "session byte budget exhausted")
	}
	if err := s.take(); err != nil {
		return nil, s.refuse(contracts.ErrScope, ev, err.(*contracts.NetError).Msg)
	}
	release, err := acquire(ctx, t.host)
	if err != nil {
		return nil, &contracts.NetError{Kind: contracts.ErrTimeout, Msg: "canceled waiting for " + t.origin}
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, classKey{}, class)
	var ip string
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		if a := i.Conn.RemoteAddr(); a != nil {
			ip, _, _ = net.SplitHostPort(a.String())
		}
	}})
	req, err := http.NewRequestWithContext(ctx, method, t.u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, s.refuse(contracts.ErrScope, ev, "invalid request")
	}
	if len(body) == 0 {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	if err := s.setHeaders(req.Header, r, class, t.origin); err != nil {
		return nil, err
	}
	start := time.Now()
	res, err := s.client.Do(req)
	if err != nil {
		var blocked errBlocked
		if errors.As(err, &blocked) {
			ev.Origin = t.origin
			return nil, s.refuse(contracts.ErrBlocked, ev, blocked.msg)
		}
		var ne *contracts.NetError
		if !errors.As(err, &ne) {
			// net/http errors quote the full URL; never pass them on.
			ne = &contracts.NetError{Kind: contracts.ErrUnreachable, Msg: "connection to " + t.origin + " failed"}
			if ctx.Err() != nil {
				ne = &contracts.NetError{Kind: contracts.ErrTimeout, Msg: "timed out: " + t.origin}
			}
		}
		ev.DurationMs, ev.Reason = since(start), ne.Msg
		s.record(ev)
		return nil, ne
	}
	defer res.Body.Close()
	out := &contracts.HTTPResponse{FinalURL: t.u.String(), Status: res.StatusCode, Header: res.Header, TLS: tlsInfo(res.TLS)}
	var reader io.Reader = res.Body
	if strings.EqualFold(res.Header.Get("Content-Encoding"), "gzip") && method != http.MethodHead {
		gz, err := gzip.NewReader(res.Body)
		if err == nil {
			defer gz.Close()
			reader = gz
			res.Header.Del("Content-Encoding")
			res.Header.Del("Content-Length")
		}
	}
	data, truncated, exhausted, rerr := s.readBody(reader, limit)
	out.Truncated = truncated
	s.mu.Lock()
	if class == contracts.ClassFixed && s.discLeft > 0 {
		s.corpus = append(s.corpus, corpusText(data))
	}
	s.mu.Unlock()
	out.Body, out.IP, out.Ms = data, ip, since(start)
	ev.IP, ev.Status, ev.BytesReceived, ev.DurationMs = ip, res.StatusCode, int64(len(data)), out.Ms
	s.record(ev)
	if exhausted {
		return out, &contracts.NetError{Kind: contracts.ErrTooLarge, Msg: "session byte budget exhausted"}
	}
	if rerr != nil && !out.Truncated {
		kind := contracts.ErrUnreachable
		if ctx.Err() != nil {
			kind = contracts.ErrTimeout
		}
		return out, &contracts.NetError{Kind: kind, Msg: "reading " + t.origin + " failed"}
	}
	return out, nil
}

// readBody reads at most limit bytes. Each chunk is charged to the session
// budget before it is read, so concurrent reads can never take the session
// past sessionCap. truncated reports bytes left unread; exhausted reports
// that the session budget, not limit, cut the body short.
func (s *Session) readBody(r io.Reader, limit int64) (data []byte, truncated, exhausted bool, err error) {
	buf := make([]byte, 32<<10)
	for {
		want := min(int64(len(buf)), limit-int64(len(data)))
		var grant int64
		if want > 0 {
			s.mu.Lock()
			grant = max(0, min(want, sessionCap-s.bytesIn))
			s.bytesIn += grant
			s.mu.Unlock()
		}
		if grant == 0 {
			// A cap is reached. One more byte, read but never kept or
			// counted, tells whether anything was cut off.
			n, err := io.ReadFull(r, buf[:1])
			if n == 0 {
				if err == io.EOF {
					err = nil
				}
				return data, false, false, err
			}
			return data, true, want > 0, nil
		}
		n, err := r.Read(buf[:grant])
		data = append(data, buf[:n]...)
		if unused := grant - int64(n); unused > 0 {
			s.mu.Lock()
			s.bytesIn -= unused
			s.mu.Unlock()
		}
		if err == io.EOF {
			return data, false, false, nil
		}
		if err != nil {
			return data, false, false, err
		}
	}
}

// statusError maps upstream rate limiting to a NetError; the response is
// still returned so engines can inspect it.
func statusError(r *contracts.HTTPResponse) error {
	if r.Status != http.StatusTooManyRequests && r.Status != 999 {
		return nil
	}
	retry, _ := strconv.Atoi(r.Get("Retry-After"))
	return &contracts.NetError{Kind: contracts.ErrRateLimited, Status: r.Status, RetryAfter: max(retry, 0), Msg: "rate limited by " + originOf(r.FinalURL)}
}

func originOf(raw string) string {
	if t, err := parseTarget(raw); err == nil {
		return t.origin
	}
	return "upstream"
}

func tlsInfo(cs *tls.ConnectionState) *contracts.TLSInfo {
	if cs == nil {
		return nil
	}
	info := &contracts.TLSInfo{Version: tls.VersionName(cs.Version), CipherSuite: tls.CipherSuiteName(cs.CipherSuite),
		ALPN: cs.NegotiatedProtocol, ServerName: cs.ServerName}
	if len(cs.PeerCertificates) > 0 {
		c := cs.PeerCertificates[0]
		info.Subject, info.Issuer, info.DNSNames = c.Subject.String(), c.Issuer.String(), c.DNSNames
		info.NotBefore, info.NotAfter = c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339)
		info.DaysLeft = int(time.Until(c.NotAfter).Hours() / 24)
	}
	return info
}
