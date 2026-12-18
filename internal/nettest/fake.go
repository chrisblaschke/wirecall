// Package nettest provides Fake, an in-memory contracts.Net and
// contracts.WebSearcher for offline engine tests. It never touches the
// network: an unmatched request fails with an ErrUnreachable NetError that
// names the missing fixture.
package nettest

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

var (
	_ contracts.Net         = (*Fake)(nil)
	_ contracts.WebSearcher = (*Fake)(nil)
)

// Fake is safe for concurrent use. Fixture maps are keyed as documented on
// each Add method; hooks, when set, run first and win if they return a
// non-nil response or error.
type Fake struct {
	mu            sync.Mutex
	http          map[string]httpFixture // "METHOD URL"
	dns           map[string]dnsFixture  // "TYPE name"
	smtp          map[string]smtpFixture // domain
	search        map[string][]contracts.SearchHit
	searchReports map[string]contracts.SearchReport
	calls         []Call

	// Optional hooks. Return (nil, nil) to fall through to fixtures.
	OnFetch          func(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error)
	OnResolve        func(ctx context.Context, q contracts.DNSQuery) (*contracts.DNSAnswer, error)
	OnProbe          func(ctx context.Context, p contracts.SMTPProbe) (*contracts.SMTPResult, error)
	OnSearch         func(ctx context.Context, q contracts.SearchQuery) ([]contracts.SearchHit, error)
	OnSearchDetailed func(ctx context.Context, q contracts.SearchQuery) (*contracts.SearchReport, error)
}

type httpFixture struct {
	resp *contracts.HTTPResponse
	err  error
}
type dnsFixture struct {
	ans contracts.DNSAnswer
	err error
}
type smtpFixture struct {
	res contracts.SMTPResult
	err error
}

// Call records one invocation in order.
type Call struct {
	Kind   string // http|dns|smtp|search
	HTTP   *contracts.HTTPRequest
	DNS    *contracts.DNSQuery
	SMTP   *contracts.SMTPProbe
	Search *contracts.SearchQuery
}

// New returns an empty Fake.
func New() *Fake {
	return &Fake{
		http:          map[string]httpFixture{},
		dns:           map[string]dnsFixture{},
		smtp:          map[string]smtpFixture{},
		search:        map[string][]contracts.SearchHit{},
		searchReports: map[string]contracts.SearchReport{},
	}
}

// Env returns a contracts.Env whose Net and Search are this Fake.
func (f *Fake) Env() contracts.Env { return contracts.Env{Net: f, Search: f} }

func httpKey(method, url string) string {
	if method == "" {
		method = "GET"
	}
	return strings.ToUpper(method) + " " + url
}

// AddResponse registers a full response for method and URL. FinalURL and
// Status default to url and 200.
func (f *Fake) AddResponse(method, url string, r *contracts.HTTPResponse) *Fake {
	cp := *r
	if cp.FinalURL == "" {
		cp.FinalURL = url
	}
	if cp.Status == 0 {
		cp.Status = 200
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.http[httpKey(method, url)] = httpFixture{resp: &cp}
	return f
}

// AddBody registers a GET response with a status, content type and body.
func (f *Fake) AddBody(url string, status int, contentType string, body []byte) *Fake {
	return f.AddResponse("GET", url, &contracts.HTTPResponse{Status: status, Body: body, Header: map[string][]string{"Content-Type": {contentType}}})
}

// AddHTML registers a 200 text/html GET response.
func (f *Fake) AddHTML(url, body string) *Fake {
	return f.AddBody(url, 200, "text/html; charset=utf-8", []byte(body))
}

// AddJSON registers a 200 application/json GET response; v is marshaled
// unless it is already a string or []byte.
func (f *Fake) AddJSON(url string, v any) *Fake {
	var body []byte
	switch t := v.(type) {
	case string:
		body = []byte(t)
	case []byte:
		body = t
	default:
		var err error
		if body, err = json.Marshal(v); err != nil {
			panic(fmt.Sprintf("nettest: AddJSON %s: %v", url, err))
		}
	}
	return f.AddBody(url, 200, "application/json", body)
}

// AddFetchError makes method+URL fail with err (typically *contracts.NetError).
func (f *Fake) AddFetchError(method, url string, err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.http[httpKey(method, url)] = httpFixture{err: err}
	return f
}

// AddDNS registers an answer for type and name (case-insensitive). Name and
// Type are filled in if empty.
func (f *Fake) AddDNS(qtype, name string, ans contracts.DNSAnswer) *Fake {
	if ans.Name == "" {
		ans.Name = name
	}
	if ans.Type == "" {
		ans.Type = strings.ToUpper(qtype)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dns[dnsKey(qtype, name)] = dnsFixture{ans: ans}
	return f
}

// AddDNSError makes a DNS query fail.
func (f *Fake) AddDNSError(qtype, name string, err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dns[dnsKey(qtype, name)] = dnsFixture{err: err}
	return f
}

func dnsKey(qtype, name string) string {
	return strings.ToUpper(qtype) + " " + strings.TrimSuffix(strings.ToLower(name), ".")
}

// AddSMTP registers the probe result for a domain.
func (f *Fake) AddSMTP(domain string, res contracts.SMTPResult) *Fake {
	if res.Domain == "" {
		res.Domain = domain
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.smtp[strings.ToLower(domain)] = smtpFixture{res: res}
	return f
}

// AddSMTPError makes a probe for domain fail (e.g. ErrUnreachable for port 25).
func (f *Fake) AddSMTPError(domain string, err error) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.smtp[strings.ToLower(domain)] = smtpFixture{err: err}
	return f
}

// AddSearch registers hits for an exact query string. Rank is filled in
// order when zero.
func (f *Fake) AddSearch(query string, hits ...contracts.SearchHit) *Fake {
	hits = slices.Clone(hits)
	for i := range hits {
		if hits[i].Rank == 0 {
			hits[i].Rank = i + 1
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.search[query] = hits
	return f
}

// AddSearchReport registers hits along with per-engine source statuses and
// warnings for an exact query string.
func (f *Fake) AddSearchReport(query string, rep contracts.SearchReport) *Fake {
	cp := contracts.SearchReport{
		Hits:     slices.Clone(rep.Hits),
		Sources:  slices.Clone(rep.Sources),
		Warnings: slices.Clone(rep.Warnings),
	}
	for i := range cp.Hits {
		if cp.Hits[i].Rank == 0 {
			cp.Hits[i].Rank = i + 1
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.searchReports[query] = cp
	f.search[query] = cp.Hits
	return f
}

func (f *Fake) record(c Call) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

// Fetch serves an HTTP fixture. HEAD falls back to the GET fixture with an
// empty body. Response bodies and headers are copied, so callers may mutate
// them. MaxBytes truncates the body and sets Truncated.
func (f *Fake) Fetch(ctx context.Context, r contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
	cp := r
	cp.Header = maps.Clone(r.Header)
	cp.Body = slices.Clone(r.Body)
	f.record(Call{Kind: contracts.EventHTTP, HTTP: &cp})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.OnFetch != nil {
		if resp, err := f.OnFetch(ctx, r); resp != nil || err != nil {
			return resp, err
		}
	}
	f.mu.Lock()
	fx, ok := f.http[httpKey(r.Method, r.URL)]
	head := false
	if !ok && strings.EqualFold(r.Method, "HEAD") {
		fx, ok = f.http[httpKey("GET", r.URL)]
		head = true
	}
	f.mu.Unlock()
	if !ok {
		return nil, &contracts.NetError{Kind: contracts.ErrUnreachable, Msg: "nettest: no fixture for " + httpKey(r.Method, r.URL)}
	}
	if fx.err != nil {
		return nil, fx.err
	}
	resp := *fx.resp
	resp.Header = maps.Clone(fx.resp.Header)
	resp.Redirects = slices.Clone(fx.resp.Redirects)
	resp.Body = slices.Clone(fx.resp.Body)
	if head {
		resp.Body = nil
	}
	if r.MaxBytes > 0 && int64(len(resp.Body)) > r.MaxBytes {
		resp.Body, resp.Truncated = resp.Body[:r.MaxBytes], true
	}
	return &resp, nil
}

// Resolve serves a DNS fixture; an unknown name returns NXDomain, matching
// what a real resolver reports for a name that does not exist.
func (f *Fake) Resolve(ctx context.Context, q contracts.DNSQuery) (contracts.DNSAnswer, error) {
	cp := q
	f.record(Call{Kind: contracts.EventDNS, DNS: &cp})
	if err := ctx.Err(); err != nil {
		return contracts.DNSAnswer{}, err
	}
	if f.OnResolve != nil {
		if ans, err := f.OnResolve(ctx, q); ans != nil || err != nil {
			if ans == nil {
				return contracts.DNSAnswer{}, err
			}
			return *ans, err
		}
	}
	f.mu.Lock()
	fx, ok := f.dns[dnsKey(q.Type, q.Name)]
	f.mu.Unlock()
	if !ok {
		return contracts.DNSAnswer{Name: q.Name, Type: strings.ToUpper(q.Type), NXDomain: true}, nil
	}
	ans := fx.ans
	ans.Records = slices.Clone(ans.Records)
	ans.MX = slices.Clone(ans.MX)
	ans.SRV = slices.Clone(ans.SRV)
	return ans, fx.err
}

// ProbeSMTP serves an SMTP fixture by domain; a missing fixture behaves like
// a blocked port 25.
func (f *Fake) ProbeSMTP(ctx context.Context, p contracts.SMTPProbe) (contracts.SMTPResult, error) {
	cp := p
	cp.Recipients = slices.Clone(p.Recipients)
	f.record(Call{Kind: contracts.EventSMTP, SMTP: &cp})
	if err := ctx.Err(); err != nil {
		return contracts.SMTPResult{}, err
	}
	if f.OnProbe != nil {
		if res, err := f.OnProbe(ctx, p); res != nil || err != nil {
			if res == nil {
				return contracts.SMTPResult{}, err
			}
			return *res, err
		}
	}
	f.mu.Lock()
	fx, ok := f.smtp[strings.ToLower(p.Domain)]
	f.mu.Unlock()
	if !ok {
		return contracts.SMTPResult{Domain: p.Domain, Reason: "smtp_unreachable"},
			&contracts.NetError{Kind: contracts.ErrUnreachable, Msg: "nettest: no SMTP fixture for " + p.Domain}
	}
	res := fx.res
	res.Recipients = slices.Clone(res.Recipients)
	res.Stages = slices.Clone(res.Stages)
	return res, fx.err
}

// Search serves hits by exact query; unknown queries return no hits. Limit
// truncates.
func (f *Fake) Search(ctx context.Context, q contracts.SearchQuery) ([]contracts.SearchHit, error) {
	rep, err := f.SearchDetailed(ctx, q)
	return rep.Hits, err
}

// SearchDetailed serves hits plus per-engine source statuses and warnings.
func (f *Fake) SearchDetailed(ctx context.Context, q contracts.SearchQuery) (contracts.SearchReport, error) {
	cp := q
	f.record(Call{Kind: "search", Search: &cp})
	if err := ctx.Err(); err != nil {
		return contracts.SearchReport{}, err
	}
	if f.OnSearchDetailed != nil {
		if rep, err := f.OnSearchDetailed(ctx, q); rep != nil || err != nil {
			if rep == nil {
				return contracts.SearchReport{}, err
			}
			return *rep, err
		}
	}
	if f.OnSearch != nil {
		if hits, err := f.OnSearch(ctx, q); hits != nil || err != nil {
			return contracts.SearchReport{Hits: hits}, err
		}
	}
	f.mu.Lock()
	rep, hasReport := f.searchReports[q.Query]
	var hits []contracts.SearchHit
	if hasReport {
		rep = contracts.SearchReport{
			Hits:     slices.Clone(rep.Hits),
			Sources:  slices.Clone(rep.Sources),
			Warnings: slices.Clone(rep.Warnings),
		}
		hits = rep.Hits
	} else {
		hits = slices.Clone(f.search[q.Query])
	}
	f.mu.Unlock()
	if q.Limit > 0 && len(hits) > q.Limit {
		hits = hits[:q.Limit]
	}
	rep.Hits = hits
	return rep, nil
}

// Calls returns a copy of every recorded call in order.
func (f *Fake) Calls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// Requests returns the recorded HTTP requests in order.
func (f *Fake) Requests() []contracts.HTTPRequest {
	var out []contracts.HTTPRequest
	for _, c := range f.Calls() {
		if c.HTTP != nil {
			out = append(out, *c.HTTP)
		}
	}
	return out
}

// URLs returns "METHOD URL" for each recorded HTTP request.
func (f *Fake) URLs() []string {
	var out []string
	for _, r := range f.Requests() {
		out = append(out, httpKey(r.Method, r.URL))
	}
	return out
}

// Count returns how many calls of kind (http, dns, smtp, search) were made.
func (f *Fake) Count(kind string) int {
	n := 0
	for _, c := range f.Calls() {
		if c.Kind == kind {
			n++
		}
	}
	return n
}

// Reset clears recorded calls but keeps fixtures.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}
