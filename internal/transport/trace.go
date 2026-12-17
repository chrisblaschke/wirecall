package transport

import (
	"net/url"
	"strings"
	"time"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// record stamps, counts and stores one event and forwards it to OnEvent.
// The trace is kept only with TraceNet; counts are always kept.
func (s *Session) record(ev contracts.NetEvent) {
	ev.Time = time.Now().Format(time.RFC3339Nano)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ev.Blocked {
		switch ev.Kind {
		case contracts.EventHTTP:
			s.summary.HTTP++
		case contracts.EventDNS:
			s.summary.DNS++
		case contracts.EventSMTP:
			s.summary.SMTP++
		}
	}
	s.summary.BytesIn += ev.BytesReceived
	if s.o.TraceNet {
		s.trace = append(s.trace, ev)
	}
	if s.o.OnEvent != nil {
		s.o.OnEvent(ev)
	}
}

// refuse records a block event and returns the matching NetError.
func (s *Session) refuse(kind contracts.NetErrKind, ev contracts.NetEvent, msg string) error {
	ev.Kind, ev.Blocked, ev.Reason = contracts.EventBlock, true, msg
	s.record(ev)
	return &contracts.NetError{Kind: kind, Msg: msg}
}

// Summary returns counts and, with TraceNet, a copy of the trace.
func (s *Session) Summary() contracts.NetworkSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.summary
	out.Trace = append([]contracts.NetEvent(nil), s.trace...)
	return out
}

// tracePath drops the query and redacts path segments that look like
// personal data (anything with an '@').
func tracePath(u *url.URL) string {
	parts := strings.Split(u.EscapedPath(), "/")
	for i, p := range parts {
		if strings.Contains(p, "@") || strings.Contains(strings.ToLower(p), "%40") {
			parts[i] = ":redacted"
		}
	}
	p := strings.Join(parts, "/")
	if len(p) > 200 {
		p = p[:200] + "..."
	}
	return p
}
