package email

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

//go:embed disposable.txt
var disposableList string
var disposable = func() map[string]bool {
	domains := map[string]bool{}
	for line := range strings.Lines(disposableList) {
		if !strings.HasPrefix(line, "#") {
			domains[strings.TrimSpace(line)] = true
		}
	}
	return domains
}()

func validDomain(d string) bool {
	return c.ValidFixedOrigin("https://"+d) && !strings.Contains(d, "*") && len(d) <= 253
}
func parse(address string) (string, bool) {
	a, err := mail.ParseAddress(address)
	var local, d string
	if i := strings.LastIndexByte(address, '@'); i >= 0 {
		local, d = address[:i], address[i+1:]
	}
	d = strings.ToLower(d)
	return d, err == nil && a.Name == "" && len(local) <= 64 && len(address) <= 254 && validDomain(d) && !strings.ContainsAny(address, "\r\n") && (a.Address == address || strings.HasPrefix(address, `"`) && strings.HasSuffix(local, `"`))
}

func queries(d string) []c.DNSQuery {
	return []c.DNSQuery{{Name: d, Type: "MX"}, {Name: d, Type: "TXT"}, {Name: "_dmarc." + d, Type: "TXT"}}
}

func implicitMXQueries(d string) []c.DNSQuery {
	return []c.DNSQuery{{Name: d, Type: "A"}, {Name: d, Type: "AAAA"}}
}

func checkProof(ctx context.Context, net c.Net, src c.SourceSpec, address string) (bool, error) {
	r, err := net.Fetch(ctx, c.HTTPRequest{Source: src.ID, URL: proofURL(src, address)})
	if err != nil {
		return false, err
	}
	if r.Status == 404 {
		return false, nil
	}
	if r.Status != 200 {
		return false, fmt.Errorf("%s HTTP %d", src.ID, r.Status)
	}
	if src.ID == key.ID {
		return strings.HasPrefix(strings.TrimSpace(string(r.Body)), "-----BEGIN PGP PUBLIC KEY BLOCK-----"), nil
	}
	var profile map[string]any
	return json.Unmarshal(r.Body, &profile) == nil && len(profile) > 0 && profile["error"] == nil, nil
}

func evidence(v *c.EmailCheck, field string, value any, source, u, method string) {
	v.Evidence = append(v.Evidence, c.Evidence{Field: field, Value: fmt.Sprint(value), Source: source, URL: u, Method: method})
}

type routing struct {
	dns        [3]c.DNSAnswer
	errs       [5]error
	noMailHost bool
	smtp       map[string]*c.SMTPResult
	err        error
	recipients []string
}

func (a *routing) nullMX() bool {
	mx := a.dns[0].MX
	return len(mx) == 1 && mx[0].Pref == 0 && strings.TrimSuffix(mx[0].Host, ".") == ""
}
func (a *routing) lookup(ctx context.Context, net c.Net, in c.Input, d string) {
	var wg sync.WaitGroup
	for i, q := range queries(d) {
		wg.Go(func() { a.dns[i], a.errs[i] = net.Resolve(ctx, q) })
	}
	wg.Wait()
	if a.nullMX() || a.errs[0] != nil {
		return
	}
	// RFC 5321 implicit MX: no MX alone does not mean no mail. A DNS
	// timeout is not a negative answer for either address family.
	if len(a.dns[0].MX) == 0 {
		var addresses [2]c.DNSAnswer
		for i, q := range implicitMXQueries(d) {
			wg.Go(func() { addresses[i], a.errs[3+i] = net.Resolve(ctx, q) })
		}
		wg.Wait()
		a.noMailHost = a.errs[3] == nil && a.errs[4] == nil && len(addresses[0].Records) == 0 && len(addresses[1].Records) == 0
	}
	if in.Bool("no-smtp", false) || a.noMailHost {
		return
	}
	// Keep catch-all controls and conversation failures local to each batch.
	a.smtp = make(map[string]*c.SMTPResult)
	for batch := range slices.Chunk(a.recipients, 20) {
		res, err := net.ProbeSMTP(ctx, c.SMTPProbe{Domain: d, Recipients: batch, HELO: in.String("helo"), CatchAllProbe: !in.Bool("no-catch-all-probe", false)})
		for _, addr := range batch {
			a.smtp[addr] = &res
		}
		if err != nil {
			a.err = err
			return
		}
		if res.Reason != "" {
			for _, addr := range a.recipients {
				if a.smtp[addr] == nil {
					a.smtp[addr] = &res
				}
			}
			return
		}
	}
}

func (a *routing) classify(v *c.EmailCheck, in c.Input) {
	for i, m := range a.dns[0].MX {
		host := strings.TrimSuffix(m.Host, ".")
		if host == "" {
			host = "."
		}
		v.MX = append(v.MX, host)
		evidence(v, fmt.Sprintf("mx[%d]", i), host, "directed", v.Domain, c.MethodDNS)
	}
	v.MailProvider = textx.MailProvider(v.Domain, a.dns[0].MX)
	if v.MailProvider != "" {
		evidence(v, "mail_provider", v.MailProvider, "directed", v.Domain, c.MethodDNS)
	}
	for i, field := range []string{"spf", "dmarc"} {
		for _, record := range a.dns[i+1].Records {
			if strings.HasPrefix(strings.ToLower(record), "v="+field+"1") {
				if i == 0 {
					v.SPF = record
				} else {
					v.DMARC = record
				}
				evidence(v, field, record, "directed", queries(v.Domain)[i+1].Name, c.MethodDNS)
				break
			}
		}
	}
	v.Verdict, v.Confidence = c.VerdictUnknown, 0.2
	method := c.MethodDNS
	switch {
	case a.errs[0] != nil:
		v.Reason = "dns_error"
	case a.nullMX():
		v.Verdict, v.Reason, v.Confidence = c.VerdictUndeliverable, "domain_rejects_mail", 1
	case a.noMailHost:
		v.Verdict, v.Reason, v.Confidence = c.VerdictUndeliverable, "no_mail_host", .9
	case in.Bool("no-smtp", false):
		v.Reason = "smtp_disabled"
	default:
		method = c.MethodSMTP
		a.applySMTP(v)
	}
	evidence(v, "verdict", v.Verdict, "directed", v.Domain, method)
	evidence(v, "reason", v.Reason, "directed", v.Domain, method)
}

func (a *routing) applySMTP(v *c.EmailCheck) {
	res := a.smtp[v.Email]
	if res == nil {
		v.Reason = "smtp_unreachable"
		return
	}
	var rcpt c.SMTPRecipientResult
	normalized := v.Email[:strings.LastIndexByte(v.Email, '@')+1] + v.Domain
	for _, r := range res.Recipients {
		if r.Probe {
			if r.Verdict == "accepted" || r.Verdict == "rejected" {
				v.CatchAll = new(r.Verdict == "accepted")
				evidence(v, "catch_all", *v.CatchAll, "directed", res.MXHost, c.MethodSMTP)
			}
			continue
		}
		// Domain comparison is case-insensitive; SMTP local parts need not be.
		if r.Address == v.Email || r.Address == normalized {
			rcpt = r
		}
	}
	v.SMTPCode = rcpt.Code
	if v.SMTPCode != 0 {
		evidence(v, "smtp_code", v.SMTPCode, "directed", res.MXHost, c.MethodSMTP)
	}
	switch {
	case res.Reason == "no_mail_host":
		v.Verdict, v.Reason, v.Confidence = c.VerdictUndeliverable, "no_mail_host", .9
	case rcpt.Reason != "":
		v.Reason = rcpt.Reason
	case rcpt.Code/100 == 4:
		v.Reason = "greylisted"
	case strings.HasPrefix(rcpt.Enhanced, "5.7."):
		v.Reason = "sender_ip_blocked"
	case rcpt.Enhanced == "5.4.1":
		v.Reason = "recipient_rejected_541"
	case rcpt.Verdict == "accepted":
		if v.CatchAll != nil && *v.CatchAll {
			v.Verdict, v.Reason, v.Confidence = c.VerdictRisky, "catch_all", .5
		} else {
			v.Verdict, v.Reason, v.Confidence = c.VerdictDeliverable, "recipient_accepted", .9
		}
	case res.Reason != "" && rcpt.Enhanced == "":
		v.Reason = res.Reason
	case rcpt.Verdict == "rejected":
		v.Verdict, v.Reason, v.Confidence = c.VerdictUndeliverable, "mailbox_missing", .95
	case rcpt.Code == 0 && a.err != nil:
		v.Reason = "smtp_unreachable"
	default:
		v.Reason = "smtp_inconclusive"
	}
}

// Group by domain: one set of DNS queries and one SMTP conversation per domain.
// Proof lookups only attest to public profiles, never mailbox deliverability.
func verify(ctx context.Context, in c.Input, env c.Env, addresses []string, knownPGP map[string]bool, r *c.EngineResult) []c.EmailCheck {
	out := make([]c.EmailCheck, len(addresses))
	routes := map[string]*routing{}
	var domains []string
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	errors := make([][2]error, len(out))
	for i, address := range addresses {
		v := &out[i]
		v.Email = strings.TrimSpace(address)
		v.Domain, v.SyntaxValid = parse(v.Email)
		evidence(v, "email", v.Email, "input", "", c.MethodPattern)
		evidence(v, "syntax_valid", v.SyntaxValid, "net/mail", "", c.MethodPattern)
		if !v.SyntaxValid {
			v.Domain = ""
			v.Verdict, v.Reason, v.Confidence = c.VerdictUndeliverable, "invalid_syntax", 1
			evidence(v, "verdict", v.Verdict, "net/mail", "", c.MethodPattern)
			evidence(v, "reason", v.Reason, "net/mail", "", c.MethodPattern)
			continue
		}
		d := v.Domain
		local, _, _ := strings.Cut(strings.ToLower(v.Email), "@")
		local, _, _ = strings.Cut(local, "+")
		v.Role = slices.Contains(strings.Fields("admin administrator abuse accounts billing careers contact customerservice devnull help hello hr info jobs legal marketing media no-reply noreply office postmaster press privacy recruitment root sales security service support team webmaster"), local)
		v.FreeProvider = slices.Contains(strings.Fields("gmail.com googlemail.com yahoo.com outlook.com hotmail.com icloud.com proton.me protonmail.com live.com aol.com"), d)
		for s := d; strings.Contains(s, "."); {
			if disposable[s] {
				v.Disposable = true
				break
			}
			_, s, _ = strings.Cut(s, ".")
		}
		evidence(v, "domain", d, "input", "", c.MethodPattern)
		evidence(v, "role", v.Role, "role_list", "", c.MethodPattern)
		evidence(v, "disposable", v.Disposable, "disposable.txt", "", c.MethodPattern)
		evidence(v, "free_provider", v.FreeProvider, "provider_list", "", c.MethodPattern)
		if routes[d] == nil {
			routes[d] = &routing{}
			domains = append(domains, d)
		}
		if !slices.Contains(routes[d].recipients, v.Email) {
			routes[d].recipients = append(routes[d].recipients, v.Email)
		}
		if in.UseSource(key) && !in.Bool("no-pgp", false) {
			if known, ok := knownPGP[v.Email]; ok {
				v.PGPKey = known
			} else {
				wg.Go(func() {
					slots <- struct{}{}
					defer func() { <-slots }()
					v.PGPKey, errors[i][0] = checkProof(ctx, env.Net, key, v.Email)
				})
			}
		}
		if in.UseSource(avatar) && !in.Bool("no-gravatar", false) {
			wg.Go(func() {
				slots <- struct{}{}
				defer func() { <-slots }()
				v.Gravatar, errors[i][1] = checkProof(ctx, env.Net, avatar, v.Email)
			})
		}
	}
	for _, d := range domains {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			routes[d].lookup(ctx, env.Net, in, d)
		})
	}
	wg.Wait()
	for _, d := range domains {
		route := routes[d]
		for _, err := range append(route.errs[:], route.err) {
			if err != nil {
				r.Warn(err.Error(), true)
			}
		}
	}
	for i := range out {
		v := &out[i]
		if !v.SyntaxValid {
			continue
		}
		for _, err := range errors[i] {
			if err != nil {
				r.Warn(err.Error(), true)
			}
		}
		if v.PGPKey {
			evidence(v, "pgp_key", true, key.ID, proofURL(key, v.Email), c.MethodAPI)
		}
		if v.Gravatar {
			evidence(v, "gravatar", true, avatar.ID, proofURL(avatar, v.Email), c.MethodAPI)
		}
		routes[v.Domain].classify(v, in)
	}
	return out
}
