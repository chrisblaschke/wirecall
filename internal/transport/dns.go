package transport

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Resolve answers one query for a name in DNS scope: seed sites and their
// subdomains, and targets learned from earlier answers. PTR takes an IP
// seen in an earlier answer. With DoH set, the query goes over HTTPS to a
// declared fixed origin instead of the system resolver.
func (s *Session) Resolve(ctx context.Context, q contracts.DNSQuery) (contracts.DNSAnswer, error) {
	qtype := strings.ToUpper(q.Type)
	ans := contracts.DNSAnswer{Name: q.Name, Type: qtype}
	ev := contracts.NetEvent{Kind: contracts.EventDNS, Class: contracts.ClassDirected, QType: qtype}
	if !s.o.Spec.Directed.DNS && !s.o.Spec.Directed.SMTP {
		return ans, s.refuse(contracts.ErrScope, ev, "this command does not resolve DNS")
	}
	name, err := normalizeHost(q.Name)
	ev.Name = name
	if err != nil {
		return ans, s.refuse(contracts.ErrBlocked, ev, "invalid DNS name")
	}
	ans.Name = name
	s.mu.Lock()
	ok := s.dnsInScope(name)
	if qtype == "PTR" {
		ok = s.dnsIPs[name]
	}
	s.mu.Unlock()
	if !ok {
		return ans, s.refuse(contracts.ErrScope, ev, "DNS name outside this command's scope")
	}
	// Keep system and DoH providers distinct even for the same name/type.
	q.Name, q.Type = name, qtype
	result, err := s.resolveCached(ctx, q, true)
	if result.Name == "" {
		return ans, err
	}
	result.Records = slices.Clone(result.Records)
	result.MX = slices.Clone(result.MX)
	result.SRV = slices.Clone(result.SRV)
	return result, err
}

// resolveCached takes a normalized, authorized query. SMTP has already
// spent its request, even when it leads the system MX lookup.
func (s *Session) resolveCached(ctx context.Context, q contracts.DNSQuery, charge bool) (contracts.DNSAnswer, error) {
	return s.dnsCache.do(ctx, s, q, func(ctx context.Context) (contracts.DNSAnswer, error) {
		if q.DoH != "" {
			return s.doh(ctx, q.DoH, q.Name, q.Type)
		}
		return s.resolveSystem(ctx, q, charge)
	}, nil)
}

func (s *Session) resolveSystem(ctx context.Context, q contracts.DNSQuery, charge bool) (contracts.DNSAnswer, error) {
	ans := contracts.DNSAnswer{Name: q.Name, Type: q.Type}
	ev := contracts.NetEvent{Kind: contracts.EventDNS, Class: contracts.ClassDirected, QType: q.Type, Name: q.Name}
	if charge {
		if err := s.take(); err != nil {
			return ans, s.refuse(contracts.ErrScope, ev, err.(*contracts.NetError).Msg)
		}
	}
	start := time.Now()
	err := s.query(ctx, &ans)
	ans.Ms, ans.Via = since(start), "system"
	ev.Answers, ev.DurationMs = len(ans.Records)+len(ans.MX)+len(ans.SRV), ans.Ms
	s.record(ev)
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		ans.NXDomain = true
	case err != nil:
		kind := contracts.ErrUnreachable
		if ctx.Err() != nil || (errors.As(err, &dnsErr) && dnsErr.IsTimeout) {
			kind = contracts.ErrTimeout
		}
		return ans, &contracts.NetError{Kind: kind, Msg: ans.Type + " lookup failed for " + ans.Name}
	}
	s.learn(ans)
	return ans, nil
}

func (s *Session) query(ctx context.Context, ans *contracts.DNSAnswer) error {
	r, name := s.resolver, ans.Name
	switch ans.Type {
	case "A", "AAAA":
		network := map[string]string{"A": "ip4", "AAAA": "ip6"}[ans.Type]
		ips, err := r.LookupNetIP(ctx, network, name)
		for _, ip := range ips {
			ans.Records = append(ans.Records, ip.Unmap().String())
		}
		return err
	case "MX":
		lookup := r.LookupMX
		if s.lookupMX != nil {
			lookup = s.lookupMX
		}
		mx, err := lookup(ctx, name)
		for _, m := range mx {
			host := m.Host
			if host != "." { // "." is a null MX (RFC 7505): the domain takes no mail
				host = strings.TrimSuffix(host, ".")
			}
			ans.MX = append(ans.MX, contracts.MXRecord{Host: host, Pref: m.Pref})
		}
		return err
	case "TXT":
		txt, err := r.LookupTXT(ctx, name)
		ans.Records = txt
		return err
	case "NS":
		ns, err := r.LookupNS(ctx, name)
		for _, n := range ns {
			ans.Records = append(ans.Records, strings.TrimSuffix(n.Host, "."))
		}
		return err
	case "CNAME":
		c, err := r.LookupCNAME(ctx, name)
		if c = strings.TrimSuffix(c, "."); err == nil && c != name {
			ans.Records = []string{c}
		}
		return err
	case "SRV":
		_, srv, err := r.LookupSRV(ctx, "", "", name)
		for _, v := range srv {
			ans.SRV = append(ans.SRV, contracts.SRVRecord{Target: strings.TrimSuffix(v.Target, "."), Port: v.Port, Priority: v.Priority, Weight: v.Weight})
		}
		return err
	case "PTR":
		names, err := r.LookupAddr(ctx, name)
		for _, n := range names {
			ans.Records = append(ans.Records, strings.TrimSuffix(n, "."))
		}
		return err
	}
	return contracts.UsageError("unsupported DNS type " + ans.Type + " (CAA, SOA and DS need DoH)")
}

// learn widens DNS scope with targets and addresses from an answer.
func (s *Session) learn(ans contracts.DNSAnswer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	add := func(h string) {
		if h, err := normalizeHost(h); err == nil {
			s.dnsNames[h] = true
		}
	}
	for _, m := range ans.MX {
		add(m.Host)
	}
	for _, v := range ans.SRV {
		add(v.Target)
	}
	for _, r := range ans.Records {
		switch ans.Type {
		case "NS", "CNAME":
			add(r)
		case "A", "AAAA":
			s.dnsIPs[r] = true
		}
	}
}

// DoH record types this client parses.
var dohTypes = map[string]uint16{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "CAA": 257}

// doh sends an RFC 8484 GET through Fetch, so the endpoint must be a fixed
// origin declared by one of the command's sources.
func (s *Session) doh(ctx context.Context, provider, name, qtype string) (contracts.DNSAnswer, error) {
	ans := contracts.DNSAnswer{Name: name, Type: qtype}
	origin, ok := dohOrigins[provider]
	code, typed := dohTypes[qtype]
	if !ok || !typed {
		return ans, contracts.UsageError(fmt.Sprintf("unsupported DoH query %s via %q", qtype, provider))
	}
	source := ""
	for id, origins := range s.fixed {
		for _, o := range origins {
			if o == origin {
				source = id
			}
		}
	}
	if source == "" {
		ev := contracts.NetEvent{Class: contracts.ClassFixed, Origin: origin, QType: qtype, Name: name}
		return ans, s.refuse(contracts.ErrScope, ev, "DoH origin not declared by this command")
	}
	resp, err := s.Fetch(ctx, contracts.HTTPRequest{Source: source, URL: origin + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(dohMessage(name, code)),
		Header: map[string]string{"Accept": "application/dns-message"}, MaxBytes: 64 << 10})
	if err != nil {
		return ans, err
	}
	if resp.Status != 200 {
		return ans, &contracts.NetError{Kind: contracts.ErrUnreachable, Status: resp.Status, Msg: "DoH query failed at " + origin}
	}
	if err := parseDoH(resp.Body, code, &ans); err != nil {
		return ans, &contracts.NetError{Kind: contracts.ErrUnreachable, Msg: "malformed DoH answer from " + origin}
	}
	ans.Via, ans.Ms = origin, resp.Ms
	s.record(contracts.NetEvent{Kind: contracts.EventDNS, Class: contracts.ClassFixed, Source: source, Origin: origin,
		QType: qtype, Name: name, Answers: len(ans.Records) + len(ans.MX), DurationMs: ans.Ms})
	s.learn(ans)
	return ans, nil
}

// dohMessage builds a query with ID 0 and recursion desired (RFC 8484 4.1).
func dohMessage(name string, qtype uint16) []byte {
	msg := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(msg, 0), qtype), 1)
}

var errMalformed = errors.New("malformed DNS message")

// parseDoH reads the answer section, keeping records of the asked type.
func parseDoH(msg []byte, qtype uint16, ans *contracts.DNSAnswer) error {
	if len(msg) < 12 {
		return errMalformed
	}
	if rcode := msg[3] & 0xf; rcode == 3 {
		ans.NXDomain = true
		return nil
	} else if rcode != 0 {
		return errMalformed
	}
	qd, an := binary.BigEndian.Uint16(msg[4:]), binary.BigEndian.Uint16(msg[6:])
	off := 12
	for range qd {
		_, next, err := readName(msg, off)
		if err != nil || next+4 > len(msg) {
			return errMalformed
		}
		off = next + 4
	}
	for range an {
		_, next, err := readName(msg, off)
		if err != nil || next+10 > len(msg) {
			return errMalformed
		}
		typ := binary.BigEndian.Uint16(msg[next:])
		size := int(binary.BigEndian.Uint16(msg[next+8:]))
		start := next + 10
		if start+size > len(msg) {
			return errMalformed
		}
		off = start + size
		if typ != qtype {
			continue
		}
		rd := msg[start:off]
		switch typ {
		case 1, 28:
			if ip, ok := netip.AddrFromSlice(rd); ok {
				ans.Records = append(ans.Records, ip.Unmap().String())
			}
		case 2, 5:
			n, _, err := readName(msg, start)
			if err != nil {
				return err
			}
			ans.Records = append(ans.Records, n)
		case 15:
			n, _, err := readName(msg, start+2)
			if err != nil || size < 3 {
				return errMalformed
			}
			ans.MX = append(ans.MX, contracts.MXRecord{Host: n, Pref: binary.BigEndian.Uint16(rd)})
		case 16:
			var b strings.Builder
			for i := 0; i < len(rd); i += 1 + int(rd[i]) {
				if i+1+int(rd[i]) > len(rd) {
					return errMalformed
				}
				b.Write(rd[i+1 : i+1+int(rd[i])])
			}
			ans.Records = append(ans.Records, b.String())
		case 6:
			mname, i, err := readName(msg, start)
			if err != nil {
				return err
			}
			rname, i, err := readName(msg, i)
			if err != nil || i+20 > off {
				return errMalformed
			}
			u := func(k int) uint32 { return binary.BigEndian.Uint32(msg[i+4*k:]) }
			ans.Records = append(ans.Records, fmt.Sprintf("%s %s %d %d %d %d %d", mname, rname, u(0), u(1), u(2), u(3), u(4)))
		case 43:
			if size < 5 {
				return errMalformed
			}
			ans.Records = append(ans.Records, fmt.Sprintf("%d %d %d %X", binary.BigEndian.Uint16(rd), rd[2], rd[3], rd[4:]))
		case 257:
			if size < 2 || 2+int(rd[1]) > size {
				return errMalformed
			}
			tag := rd[2 : 2+int(rd[1])]
			ans.Records = append(ans.Records, fmt.Sprintf("%d %s %q", rd[0], tag, rd[2+int(rd[1]):]))
		}
	}
	return nil
}

// readName decodes a possibly compressed name at off and returns the
// offset just past it in the original position.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	for jumps := 0; ; {
		if off >= len(msg) {
			return "", 0, errMalformed
		}
		n := int(msg[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case n&0xc0 == 0xc0:
			if off+1 >= len(msg) || jumps > 32 {
				return "", 0, errMalformed
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			jumps++
		case n > 63 || off+1+n > len(msg):
			return "", 0, errMalformed
		default:
			labels = append(labels, strings.ToLower(string(msg[off+1:off+1+n])))
			off += 1 + n
		}
	}
}
