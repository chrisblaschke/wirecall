package contracts

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// Net is the only way an engine reaches the network. The single non-test
// implementation is transport.Session, which enforces destination classes
// (fixed, directed, discovered, local), SSRF checks, caps, pacing and the
// trace. internal/nettest.Fake implements it for offline tests.
//
// Errors returned by Net methods are *NetError whenever wirecall or the
// upstream refused the request, so engines can branch on Kind.
type Net interface {
	Fetch(ctx context.Context, r HTTPRequest) (*HTTPResponse, error)
	Resolve(ctx context.Context, q DNSQuery) (DNSAnswer, error)
	// ProbeSMTP receives a domain, never a host: the session resolves MX
	// itself, checks every IP and speaks only EHLO, MAIL FROM:<>, RCPT,
	// RSET and QUIT on port 25.
	ProbeSMTP(ctx context.Context, p SMTPProbe) (SMTPResult, error)
}

// UAProfile selects the User-Agent the session sends. Engines never set the
// User-Agent header themselves; the transport drops it.
type UAProfile string

const (
	UADefault UAProfile = ""        // honest "wirecall/<version> (+ProjectURL)"
	UABrowser UAProfile = "browser" // current desktop browser string, for pages that reject tools
	UABot     UAProfile = "bot"     // honest crawler identity for robots.txt-governed crawls
)

// HTTPRequest is one outbound request. Source names the SourceSpec.ID (or
// "directed" for user targets) so the trace and redirect policy can attribute
// it. Header is filtered through the transport's allowlist (Accept,
// Accept-Language, Content-Type); Referer, Cookie and credentials are never
// accepted from engines. MaxBytes <= 0 uses the class default cap.
type HTTPRequest struct {
	Source   string            `json:"source"`
	Method   string            `json:"method"` // empty means GET
	URL      string            `json:"url"`
	Header   map[string]string `json:"-"`
	Body     []byte            `json:"-"`
	UA       UAProfile         `json:"ua,omitempty"`
	MaxBytes int64             `json:"max_bytes,omitempty"`
}

// HTTPResponse holds untrusted upstream bytes. Body is already decompressed
// and capped; Truncated reports that the cap was hit. Redirects lists every
// hop before FinalURL.
type HTTPResponse struct {
	FinalURL  string              `json:"final_url"`
	Status    int                 `json:"status"`
	Header    map[string][]string `json:"-"`
	Body      []byte              `json:"-"`
	Truncated bool                `json:"truncated,omitempty"`
	Redirects []string            `json:"redirects,omitempty"`
	IP        string              `json:"ip,omitempty"`
	TLS       *TLSInfo            `json:"tls,omitempty"`
	Ms        int64               `json:"ms"`
}

// Get returns the first value of a header, case-insensitively.
func (r *HTTPResponse) Get(name string) string {
	if r == nil {
		return ""
	}
	return HeaderValue(r.Header, name)
}

// HeaderValue returns the first value, including for noncanonical header names.
func HeaderValue(headers map[string][]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// TLSInfo summarizes the negotiated connection and leaf certificate.
// Times are RFC 3339 in UTC.
type TLSInfo struct {
	Version     string   `json:"version"` // "TLS 1.3"
	CipherSuite string   `json:"cipher_suite,omitempty"`
	ALPN        string   `json:"alpn,omitempty"`
	ServerName  string   `json:"server_name,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	DNSNames    []string `json:"dns_names,omitempty"`
	NotBefore   string   `json:"not_before,omitempty"`
	NotAfter    string   `json:"not_after,omitempty"`
	DaysLeft    int      `json:"days_left,omitempty"`
}

// DNSQuery asks for one record type. Type is A, AAAA, MX, TXT, NS, CNAME, SRV
// or PTR through the system resolver; CAA and SOA require DoH set to google,
// cloudflare or quad9 (fixed origins).
type DNSQuery struct {
	Name string `json:"name"`
	Type string `json:"type"`
	DoH  string `json:"doh,omitempty"`
}

// ResolveAll runs independent lookups concurrently and preserves query order,
// including partial answers and errors.
func ResolveAll(ctx context.Context, net Net, queries []DNSQuery) ([]DNSAnswer, []error) {
	answers := make([]DNSAnswer, len(queries))
	errs := make([]error, len(queries))
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Go(func() { answers[i], errs[i] = net.Resolve(ctx, q) })
	}
	wg.Wait()
	return answers, errs
}

// DNSAnswer holds parsed records. Records carries A/AAAA/TXT/NS/CNAME/PTR/
// CAA/SOA values as strings; MX and SRV use their typed slices.
type DNSAnswer struct {
	Name     string      `json:"name"`
	Type     string      `json:"type"`
	Records  []string    `json:"records,omitempty"`
	MX       []MXRecord  `json:"mx,omitempty"`
	SRV      []SRVRecord `json:"srv,omitempty"`
	NXDomain bool        `json:"nxdomain,omitempty"`
	Via      string      `json:"via,omitempty"` // resolver address or DoH origin
	Ms       int64       `json:"ms"`
}

type MXRecord struct {
	Host string `json:"host"`
	Pref uint16 `json:"pref"`
}

type SRVRecord struct {
	Target   string `json:"target"`
	Port     uint16 `json:"port"`
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
}

// SMTPProbe asks whether a domain's mail servers accept Recipients. HELO
// empty means the session default. CatchAllProbe adds one random local part,
// reported with Probe set.
type SMTPProbe struct {
	Domain        string   `json:"domain"`
	Recipients    []string `json:"recipients"`
	HELO          string   `json:"helo,omitempty"`
	CatchAllProbe bool     `json:"catch_all_probe,omitempty"`
}

// SMTPResult is the conversation summary. Reason explains an inconclusive
// result: sender_ip_blocked, smtp_unreachable, greylisted, no_mx, timeout.
type SMTPResult struct {
	Domain     string                `json:"domain"`
	MXHost     string                `json:"mx_host,omitempty"`
	IP         string                `json:"ip,omitempty"`
	Recipients []SMTPRecipientResult `json:"recipients,omitempty"`
	Stages     []string              `json:"stages,omitempty"` // "EHLO 250", "RCPT 550"
	Reason     string                `json:"reason,omitempty"`
	Ms         int64                 `json:"ms"`
}

// SMTPRecipientResult classifies one RCPT reply. Verdict is accepted,
// rejected or unknown; 5.7.x policy rejections are unknown, never rejected.
// Reason explains an unknown verdict for this recipient only (greylisted,
// sender_ip_blocked, recipient_rejected_541); SMTPResult.Reason is set only
// when the whole conversation failed.
type SMTPRecipientResult struct {
	Address  string `json:"address"`
	Probe    bool   `json:"probe,omitempty"`
	Code     int    `json:"code"`
	Enhanced string `json:"enhanced,omitempty"` // "5.1.1"
	Message  string `json:"message,omitempty"`
	Verdict  string `json:"verdict"`
	Reason   string `json:"reason,omitempty"`
}

// Destination classes recorded on every NetEvent.
const (
	ClassFixed      = "fixed"
	ClassDirected   = "directed"
	ClassDiscovered = "discovered"
	ClassLocal      = "local"
)

// NetEvent kinds.
const (
	EventDNS      = "dns"
	EventResolver = "resolver" // the UDP/TCP dial to a nameserver itself
	EventHTTP     = "http"
	EventSMTP     = "smtp"
	EventBlock    = "block"
)

// NetEvent records one allowed or blocked network event for --trace-net.
// Time is RFC 3339 with an offset. Path omits the query string and redacts
// sensitive segments.
type NetEvent struct {
	Time          string   `json:"time"`
	Kind          string   `json:"kind"`
	Class         string   `json:"class,omitempty"`
	Source        string   `json:"source,omitempty"`
	Method        string   `json:"method,omitempty"`
	Origin        string   `json:"origin,omitempty"`
	Path          string   `json:"path,omitempty"`
	IP            string   `json:"ip,omitempty"`
	Port          int      `json:"port,omitempty"`
	Status        int      `json:"status,omitempty"`
	QType         string   `json:"qtype,omitempty"`
	Name          string   `json:"name,omitempty"`
	Answers       int      `json:"answers,omitempty"`
	SMTPStages    []string `json:"smtp_stages,omitempty"`
	BytesSent     int64    `json:"bytes_sent,omitempty"`
	BytesReceived int64    `json:"bytes_received,omitempty"`
	DurationMs    int64    `json:"duration_ms"`
	Blocked       bool     `json:"blocked,omitempty"`
	Reason        string   `json:"reason,omitempty"`
}

// NetErrKind classifies a refused or failed network operation.
type NetErrKind string

const (
	ErrBlocked     NetErrKind = "blocked"      // SSRF or special-purpose address (exit 4)
	ErrScope       NetErrKind = "scope"        // destination outside the allowed classes or a cap hit (exit 4)
	ErrRateLimited NetErrKind = "rate_limited" // 429, LinkedIn 999 (exit 6)
	ErrWalled      NetErrKind = "walled"       // sign-in wall or 403 login redirect (exit 6)
	ErrChallenge   NetErrKind = "challenge"    // captcha or JS challenge page (exit 6)
	ErrTimeout     NetErrKind = "timeout"      // (exit 1)
	ErrUnreachable NetErrKind = "unreachable"  // DNS failure, refused, port 25 blocked (exit 1)
	ErrTooLarge    NetErrKind = "too_large"    // size cap exceeded where truncation is not acceptable (exit 1)
)

// NetError is returned by Net implementations. Msg is safe to display.
type NetError struct {
	Kind       NetErrKind `json:"kind"`
	Status     int        `json:"status,omitempty"`
	RetryAfter int        `json:"retry_after,omitempty"` // seconds
	Msg        string     `json:"msg"`
}

func (e *NetError) Error() string {
	if e.Msg == "" {
		return string(e.Kind)
	}
	return fmt.Sprintf("%s: %s", e.Kind, e.Msg)
}

// ExitCode maps the kind to the process exit code.
func (e *NetError) ExitCode() int {
	switch e.Kind {
	case ErrBlocked, ErrScope:
		return ExitPolicy
	case ErrRateLimited, ErrWalled, ErrChallenge:
		return ExitUpstreamRefused
	}
	return ExitRuntime
}

// Detail converts the error for an EngineResult.
func (e *NetError) Detail() *ErrorDetail {
	d := &ErrorDetail{Message: e.Error(), ExitCode: e.ExitCode(), StatusCode: e.Status, RetryAfterSeconds: e.RetryAfter}
	switch d.ExitCode {
	case ExitPolicy:
		d.Code = CodePolicy
	case ExitUpstreamRefused:
		d.Code = CodeUpstreamRefused
		d.NextAction = "wait and retry, or use a search-engine fallback"
	default:
		d.Code = CodeRuntime
		if e.Kind == ErrTimeout {
			d.Code = CodeTimeout
		}
	}
	return d
}
