package transport

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// port25DownUntil (Unix nanoseconds) skips SMTP for a while after every
// mail host timed out, which usually means the network blocks outbound port
// 25. A refusal from one dead MX is not evidence of that, and the flag
// expires so a long-running MCP server recovers when the network does.
var port25DownUntil atomic.Int64

const (
	maxRecipients = 20
	defaultHELO   = "localhost" // never the machine's real host name
	port25TTL     = 5 * time.Minute
)

func port25Down() bool { return time.Now().UnixNano() < port25DownUntil.Load() }

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ProbeSMTP asks the domain's mail servers whether they accept recipients.
// It speaks only EHLO, MAIL FROM:<>, RCPT TO, RSET and QUIT; no message is
// ever sent. An inconclusive outcome is a result with Reason, not an error.
func (s *Session) ProbeSMTP(ctx context.Context, p contracts.SMTPProbe) (contracts.SMTPResult, error) {
	res := contracts.SMTPResult{Domain: p.Domain}
	ev := contracts.NetEvent{Kind: contracts.EventSMTP, Class: contracts.ClassDirected, Port: 25, Name: p.Domain}
	if !s.o.Spec.Directed.SMTP {
		return res, s.refuse(contracts.ErrScope, ev, "this command does not probe SMTP")
	}
	domain, err := normalizeHost(p.Domain)
	if _, ipErr := netip.ParseAddr(domain); err != nil || ipErr == nil {
		return res, s.refuse(contracts.ErrBlocked, ev, "invalid mail domain")
	}
	res.Domain, ev.Name = domain, domain
	s.mu.Lock()
	inScope := false
	for seed := range s.seeds {
		inScope = inScope || withinSite(domain, site(seed))
	}
	s.mu.Unlock()
	if !inScope {
		return res, s.refuse(contracts.ErrScope, ev, "mail domain outside this command's targets")
	}
	rcpts, err := recipients(p, domain)
	if err != nil {
		return res, s.refuse(contracts.ErrScope, ev, err.Error())
	}
	unknown := func(reason string) (contracts.SMTPResult, error) {
		res.Reason = reason
		for _, r := range rcpts {
			res.Recipients = append(res.Recipients, contracts.SMTPRecipientResult{Address: r, Probe: isProbe(r), Verdict: "unknown", Reason: reason})
		}
		return res, nil
	}
	if port25Down() {
		return unknown("smtp_unreachable")
	}
	if err := s.take(); err != nil {
		return res, s.refuse(contracts.ErrScope, ev, err.(*contracts.NetError).Msg)
	}
	start := time.Now()
	hosts, reason := s.mxHosts(ctx, domain)
	if reason != "" {
		return unknown(reason)
	}
	var conn net.Conn
	var blocked errBlocked
	allTimedOut := true
	for _, h := range hosts[:min(2, len(hosts))] {
		if conn, err = s.dialChecked(ctx, contracts.ClassDirected, "tcp", h, 25, false); err == nil {
			res.MXHost = h
			break
		}
		if errors.As(err, &blocked) {
			s.refuse(contracts.ErrBlocked, contracts.NetEvent{Class: contracts.ClassDirected, Name: h, Port: 25}, blocked.msg)
		}
		allTimedOut = allTimedOut && isTimeout(err)
	}
	if conn == nil {
		if errors.As(err, &blocked) {
			return res, &contracts.NetError{Kind: contracts.ErrBlocked, Msg: blocked.msg}
		}
		// The caller's own deadline is not evidence about port 25.
		if allTimedOut && ctx.Err() == nil {
			port25DownUntil.Store(time.Now().Add(port25TTL).UnixNano())
		}
		return unknown("smtp_unreachable")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(requestTimeout))
	if a, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		res.IP = a.IP.String()
	}
	out, err := s.converse(conn, p.HELO, rcpts, res, unknown)
	out.Ms = since(start)
	ev.Name, ev.IP, ev.SMTPStages, ev.DurationMs, ev.Reason = out.MXHost, out.IP, out.Stages, out.Ms, out.Reason
	s.record(ev)
	return out, err
}

// converse runs the dialogue on a checked connection.
func (s *Session) converse(conn net.Conn, helo string, rcpts []string, res contracts.SMTPResult,
	unknown func(string) (contracts.SMTPResult, error)) (contracts.SMTPResult, error) {
	stage := func(cmd string, err error) (int, string, string) {
		code, enhanced, msg := smtpReply(err)
		res.Stages = append(res.Stages, cmd+" "+strconv.Itoa(code))
		return code, enhanced, msg
	}
	c, err := smtp.NewClient(conn, res.MXHost)
	if err != nil {
		code, enhanced, msg := stage("BANNER", err)
		r, _ := unknown(refusalReason(code, enhanced, msg))
		r.Stages, r.MXHost, r.IP = res.Stages, res.MXHost, res.IP
		return r, nil
	}
	defer c.Close()
	if helo == "" || strings.ContainsAny(helo, " \r\n") {
		helo = defaultHELO
	}
	if err := c.Hello(helo); err != nil {
		return res, &contracts.NetError{Kind: contracts.ErrScope, Msg: "invalid HELO name"}
	}
	// EHLO is sent lazily before MAIL, so a failure here may be either.
	if code, enhanced, msg := stage("MAIL", c.Mail("")); code >= 400 {
		r, _ := unknown(refusalReason(code, enhanced, msg))
		r.Stages, r.MXHost, r.IP = res.Stages, res.MXHost, res.IP
		c.Quit()
		return r, nil
	}
	// Each reply is kept with its own recipient: one greylisted or
	// policy-blocked address (or the catch-all probe) says nothing about the
	// others, so it never sets the conversation's Reason.
	for _, addr := range rcpts {
		code, enhanced, msg := stage("RCPT", c.Rcpt(addr))
		verdict, reason := rcptVerdict(code, enhanced, msg)
		if len(msg) > 200 {
			msg = msg[:200]
		}
		res.Recipients = append(res.Recipients, contracts.SMTPRecipientResult{Address: addr, Probe: isProbe(addr),
			Code: code, Enhanced: enhanced, Message: msg, Verdict: verdict, Reason: reason})
	}
	stage("RSET", c.Reset())
	stage("QUIT", c.Quit())
	return res, nil
}

// mxHosts returns hosts to try in preference order: MX targets, or the
// domain itself when it has no MX (RFC 5321 5.1). A null MX means no mail;
// so does a domain with neither MX nor address records (no_mail_host).
func (s *Session) mxHosts(ctx context.Context, domain string) ([]string, string) {
	start := time.Now()
	var mx []*net.MX
	var err error
	if s.lookupMX != nil {
		mx, err = s.lookupMX(ctx, domain)
	} else {
		mx, err = s.resolver.LookupMX(ctx, domain)
	}
	s.record(contracts.NetEvent{Kind: contracts.EventDNS, Class: contracts.ClassDirected, QType: "MX", Name: domain, Answers: len(mx), DurationMs: since(start)})
	var dnsErr *net.DNSError
	switch {
	case err != nil && errors.As(err, &dnsErr) && dnsErr.IsNotFound, err == nil && len(mx) == 0:
		// The implicit MX is the domain's own A/AAAA. Resolving it here
		// (cached for the dial) separates a domain that does not exist
		// from a mail host that is merely unreachable.
		if _, err := s.ips(ctx, contracts.ClassDirected, domain); err != nil {
			var nh noHostError
			switch {
			case errors.As(err, &nh):
				return nil, "no_mail_host"
			case ctx.Err() != nil:
				return nil, "timeout"
			}
			return nil, "smtp_unreachable"
		}
		return []string{domain}, ""
	case err != nil && ctx.Err() != nil:
		return nil, "timeout"
	case err != nil:
		return nil, "no_mx"
	case len(mx) == 1 && (mx[0].Host == "." || mx[0].Host == ""):
		return nil, "no_mx"
	}
	var hosts []string
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range mx {
		if h, err := normalizeHost(m.Host); err == nil {
			hosts = append(hosts, h)
			s.dnsNames[h] = true
		}
	}
	if len(hosts) == 0 {
		return nil, "no_mx"
	}
	return hosts, ""
}

const probePrefix = "wirecall-probe-"

func isProbe(addr string) bool { return strings.HasPrefix(addr, probePrefix) }

// recipients validates targets (all at domain) and appends the catch-all
// probe address when asked.
func recipients(p contracts.SMTPProbe, domain string) ([]string, error) {
	if len(p.Recipients) == 0 || len(p.Recipients) > maxRecipients {
		return nil, errors.New("need 1 to 20 recipients")
	}
	var out []string
	for _, r := range p.Recipients {
		at := strings.LastIndexByte(r, '@')
		if at < 1 || at > 64 || strings.ContainsAny(r[:at], " <>\r\n\t") {
			return nil, errors.New("invalid recipient address")
		}
		if d, err := normalizeHost(r[at+1:]); err != nil || d != domain {
			return nil, errors.New("every recipient must be at the probed domain")
		}
		out = append(out, r[:at]+"@"+domain)
	}
	if p.CatchAllProbe {
		out = append(out, probePrefix+strings.ToLower(rand.Text()[:12])+"@"+domain)
	}
	return out, nil
}

// smtpReply extracts the reply code, enhanced status and text from an
// error; nil is a 250.
func smtpReply(err error) (int, string, string) {
	if err == nil {
		return 250, "", ""
	}
	var te *textproto.Error
	if !errors.As(err, &te) {
		return 0, "", "connection lost"
	}
	msg := strings.TrimSpace(te.Msg)
	first, rest, _ := strings.Cut(msg, " ")
	if parts := strings.Split(first, "."); len(parts) == 3 && len(parts[0]) == 1 && strings.Trim(first, "0123456789.") == "" {
		return te.Code, first, rest
	}
	return te.Code, "", msg
}

func policyBlock(enhanced, msg string) bool {
	if strings.HasPrefix(enhanced, "5.7.") {
		return true
	}
	m := strings.ToLower(msg)
	for _, k := range []string{"spamhaus", "pbl", "policy", "client host", "blocked", "blacklist", "blocklist", "reputation"} {
		if strings.Contains(m, k) {
			return true
		}
	}
	return false
}

// relayDenied matches 5.4.1 and its bare-text forms. Microsoft 365 answers
// "550 5.4.1 Recipient address rejected: Access denied" both for unknown
// mailboxes (directory-based edge blocking) and for tenants that refuse
// unauthenticated probes, so it is never proof the mailbox is missing.
func relayDenied(enhanced, msg string) bool {
	if enhanced == "5.4.1" {
		return true
	}
	m := strings.ToLower(msg)
	return enhanced == "" && (strings.Contains(m, "relay access denied") || strings.Contains(m, "relaying denied"))
}

// rcptVerdict: accepted on 2xx; rejected only for a mailbox-level 5xx
// (5.1.x, or a bare 550/551/553); 5.4.1, policy blocks and 4xx are unknown.
func rcptVerdict(code int, enhanced, msg string) (verdict, reason string) {
	switch {
	case code >= 200 && code < 300:
		return "accepted", ""
	case code >= 500 && relayDenied(enhanced, msg):
		return "unknown", "recipient_rejected_541"
	case code >= 500 && policyBlock(enhanced, msg):
		return "unknown", "sender_ip_blocked"
	case code >= 500 && (strings.HasPrefix(enhanced, "5.1.") || (enhanced == "" && (code == 550 || code == 551 || code == 553))):
		return "rejected", ""
	case code >= 400 && code < 500:
		return "unknown", "greylisted"
	}
	return "unknown", ""
}

func refusalReason(code int, enhanced, msg string) string {
	switch {
	case code >= 500 && policyBlock(enhanced, msg):
		return "sender_ip_blocked"
	case code >= 400 && code < 500:
		return "greylisted"
	}
	return "smtp_unreachable"
}
