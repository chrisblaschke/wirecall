package email

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func TestExamplesAndPrivacy(t *testing.T) {
	for _, kind := range []string{"find", "verify"} {
		e := Engine{Kind: kind}
		s := e.Spec()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		p, err := e.Plan(c.Input{Args: s.Examples[0].Args})
		if err != nil || len(p.Targets) == 0 || p.NetworkRequestsMade != 0 {
			t.Fatal(p, err)
		}
	}
	in := c.Input{Args: map[string]any{"email": "a@example.org", "no-pgp": true, "no-smtp": true, "no-gravatar": true}}
	p, err := (Engine{Kind: "verify"}).Plan(in)
	if err != nil || len(p.Targets) != 5 {
		t.Fatal(p, err)
	}
	for _, v := range p.Targets {
		if v.Kind != c.EventDNS {
			t.Fatal(v)
		}
	}
}

func TestPaddedAddressPlan(t *testing.T) {
	e := Engine{Kind: "verify"}
	for _, dnsOnly := range []bool{false, true} {
		in := c.Input{Args: map[string]any{"email": "a@example.org", "no-pgp": dnsOnly, "no-smtp": dnsOnly, "no-gravatar": dnsOnly}}
		want, err := e.Plan(in)
		if err != nil {
			t.Fatal(err)
		}
		in.Args["email"] = " \ta@example.org  "
		got, err := e.Plan(in)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("dnsOnly=%v: padded plan %+v, want %+v, err %v", dnsOnly, got, want, err)
		}
	}
}

func TestNullMXAndSyntax(t *testing.T) {
	for _, host := range []string{".", ""} {
		f := nettest.New().AddDNS("MX", "mailinator.com", c.DNSAnswer{MX: []c.MXRecord{{Host: host, Pref: 0}}}).
			AddDNS("TXT", "mailinator.com", c.DNSAnswer{Records: []string{"other", "v=spf1 -all"}}).
			AddDNS("TXT", "_dmarc.mailinator.com", c.DNSAnswer{Records: []string{"v=DMARC1; p=reject"}})
		r := (Engine{Kind: "verify"}).Run(t.Context(), c.Input{Args: map[string]any{"email": []string{"broken", "support@mailinator.com", "admin+test@mailinator.com"}, "no-gravatar": true, "no-pgp": true}}, f.Env())
		if !r.OK || r.Count != 3 || f.Count("smtp") != 0 || f.Count("dns") != 3 || f.Count("http") != 0 {
			t.Fatal(r)
		}
		if r.Items[0].(c.EmailCheck).Reason != "invalid_syntax" {
			t.Fatal(r)
		}
		for _, v := range r.Items[1:] {
			check := v.(c.EmailCheck)
			if !check.Disposable || !check.Role || check.Verdict != "undeliverable" || check.Reason != "domain_rejects_mail" || check.SPF != "v=spf1 -all" || check.DMARC == "" {
				t.Fatal(check)
			}
		}
	}
	if len(disposable) < 300 || disposable["gmail.com"] {
		t.Fatal("unexpected disposable domain list")
	}
}

func TestVerdicts(t *testing.T) {
	for _, tt := range []struct {
		reason, verdict, control string
		code                     int
		expected                 string
	}{
		{"sender_ip_blocked", "rejected", "", 550, "unknown"},
		{"smtp_unreachable", "", "", 0, "unknown"},
		{"", "accepted", "accepted", 250, "risky"},
		{"", "accepted", "rejected", 250, "deliverable"},
		{"", "rejected", "rejected", 550, "undeliverable"},
		{"", "rejected", "rejected", 451, "unknown"},
	} {
		f := nettest.New().AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "aspmx.example.org."}}})
		f.OnProbe = func(_ context.Context, p c.SMTPProbe) (*c.SMTPResult, error) {
			if !p.CatchAllProbe || p.HELO != "mail.example.org" || len(p.Recipients) != 1 {
				t.Errorf("bad probe %+v", p)
			}
			return &c.SMTPResult{Reason: tt.reason, Recipients: []c.SMTPRecipientResult{{Address: p.Recipients[0], Code: tt.code, Verdict: tt.verdict}, {Probe: true, Verdict: tt.control}}}, nil
		}
		a := "alex@example.org"
		f.AddJSON(fmt.Sprintf("%s/v3/profiles/%x", gravatar, sha256.Sum256([]byte(a))), `{"display_name":"Alex"}`)
		f.AddBody(openpgp+"/vks/v1/by-email/"+a, 200, "application/pgp-keys", []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----"))
		in := c.Input{Args: map[string]any{"email": a, "helo": "mail.example.org"}}
		r := (Engine{Kind: "verify"}).Run(t.Context(), in, f.Env())
		v := r.Items[0].(c.EmailCheck)
		if v.Verdict != tt.expected || tt.reason != "" && v.Reason != tt.reason || !v.Gravatar || !v.PGPKey || v.Role || v.Disposable {
			t.Fatal(v)
		}
		if tt.control == "accepted" && (v.CatchAll == nil || !*v.CatchAll) {
			t.Fatal(v)
		}
		in.Args["no-smtp"] = true
		r = (Engine{Kind: "verify"}).Run(t.Context(), in, f.Env())
		if r.Items[0].(c.EmailCheck).Verdict != "unknown" || f.Count("smtp") != 1 {
			t.Fatal(r)
		}
	}
}
func TestImplicitMX(t *testing.T) {
	for _, tt := range []struct {
		name string
		addr c.DNSAnswer
		err  error
		want string
	}{
		{"missing", c.DNSAnswer{NXDomain: true}, nil, "no_mail_host"},
		{"ipv6 only", c.DNSAnswer{Records: []string{"2001:db8::1"}}, nil, "smtp_disabled"},
		{"timeout", c.DNSAnswer{}, context.DeadlineExceeded, "smtp_disabled"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := nettest.New().AddDNS("AAAA", "example.org", tt.addr)
			if tt.err != nil {
				f.AddDNSError("AAAA", "example.org", tt.err)
			}
			in := c.Input{Args: map[string]any{"email": "test@example.org", "no-pgp": true, "no-gravatar": true, "no-smtp": true}}
			r := (Engine{Kind: "verify"}).Run(t.Context(), in, f.Env())
			v := r.Items[0].(c.EmailCheck)
			if v.Reason != tt.want || f.Count("smtp") != 0 || (v.Verdict == c.VerdictUndeliverable) != (tt.want == "no_mail_host") {
				t.Fatal(v)
			}
		})
	}
	f := nettest.New().AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "mx.example.org"}}}).
		AddSMTP("example.org", c.SMTPResult{Reason: "no_mail_host"})
	r := (Engine{Kind: "verify"}).Run(t.Context(), c.Input{Args: map[string]any{"email": "test@example.org", "no-pgp": true, "no-gravatar": true}}, f.Env())
	if v := r.Items[0].(c.EmailCheck); v.Verdict != c.VerdictUndeliverable || v.Reason != "no_mail_host" || v.Confidence != .9 {
		t.Fatal(v)
	}
}

func TestRecipientRepliesAreIndependent(t *testing.T) {
	f := nettest.New().AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "aspmx.l.google.com."}}})
	rcpts := []c.SMTPRecipientResult{
		{Address: "a@example.org", Code: 250, Verdict: "accepted"},
		{Address: "b@example.org", Code: 451, Verdict: "unknown", Reason: "greylisted"},
		{Address: "c@example.org", Code: 550, Verdict: "unknown", Enhanced: "5.4.1", Reason: "recipient_rejected_541"},
		{Address: "d@example.org", Code: 550, Verdict: "unknown", Reason: "sender_ip_blocked"},
		{Address: "e@example.org", Code: 550, Verdict: "rejected", Enhanced: "5.1.1"},
		{Probe: true, Code: 451, Verdict: "unknown", Reason: "greylisted"},
	}
	f.AddSMTP("example.org", c.SMTPResult{Recipients: rcpts})
	in := c.Input{Args: map[string]any{"email": []string{"a@example.org", "b@example.org", "c@example.org", "d@example.org", "e@example.org"}, "no-pgp": true, "no-gravatar": true}}
	r := (Engine{Kind: "verify"}).Run(t.Context(), in, f.Env())
	for i, reason := range []string{"recipient_accepted", "greylisted", "recipient_rejected_541", "sender_ip_blocked", "mailbox_missing"} {
		v := r.Items[i].(c.EmailCheck)
		if v.Reason != reason || v.MailProvider != "Google Workspace" || v.SMTPCode != rcpts[i].Code || v.Verdict != []string{"deliverable", "unknown", "unknown", "unknown", "undeliverable"}[i] {
			t.Fatal(v)
		}
	}
}

func TestSMTPBatchesKeepTheirOwnControlAndResult(t *testing.T) {
	var addresses []string
	for i := range 21 {
		addresses = append(addresses, fmt.Sprintf("user%d@example.org", i))
	}
	f := nettest.New().AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "mx.example.org"}}})
	f.OnProbe = func(_ context.Context, p c.SMTPProbe) (*c.SMTPResult, error) {
		if len(p.Recipients) == 1 {
			return &c.SMTPResult{Reason: "greylisted"}, nil
		}
		res := &c.SMTPResult{}
		for _, address := range p.Recipients {
			res.Recipients = append(res.Recipients, c.SMTPRecipientResult{Address: address, Verdict: "accepted", Code: 250})
		}
		res.Recipients = append(res.Recipients, c.SMTPRecipientResult{Probe: true, Verdict: "accepted", Code: 250})
		return res, nil
	}
	in := c.Input{Args: map[string]any{"email": addresses, "no-pgp": true, "no-gravatar": true}}
	r := (Engine{Kind: "verify"}).Run(t.Context(), in, f.Env())
	if !r.OK || r.Count != 21 || f.Count("smtp") != 2 {
		t.Fatal(r)
	}
	for i, item := range r.Items {
		v := item.(c.EmailCheck)
		if i < 20 && v.Reason != "catch_all" || i == 20 && (v.Reason != "greylisted" || v.CatchAll != nil) {
			t.Fatal(v)
		}
	}
}

func TestAcceptanceIsNotAttribution(t *testing.T) {
	f := nettest.New().AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "mx.example.org"}}}).
		AddSMTP("example.org", c.SMTPResult{Recipients: []c.SMTPRecipientResult{{Address: "alex.smith@example.org", Code: 250, Verdict: "accepted"}}})
	for _, path := range paths {
		f.AddHTML("https://example.org"+path, "")
	}
	f.AddHTML("https://example.org/team", "jane.doe@example.org")
	in := c.Input{Args: map[string]any{"name": "Alex Smith", "domain": "example.org", "no-pgp": true, "no-gravatar": true}, NoIndex: true, Limit: 1}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	v := r.Items[0].(c.EmailCandidate)
	if v.Published || v.Confidence > .55 || v.Status != "inferred" || v.Check == nil || v.Check.Verdict != c.VerdictDeliverable {
		t.Fatal(v)
	}
}

func TestNamedPublication(t *testing.T) {
	f := nettest.New().AddHTML("https://example.org/team", `<a href="mailto:a.smith42@example.org">Alex Smith</a><a href="mailto:other@example.org">Other Person</a>`)
	in := c.Input{Args: map[string]any{"name": "Alex Smith", "domain": "example.org", "verify": false, "no-pgp": true}}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	v := r.Items[0].(c.EmailCandidate)
	if v.Email != "a.smith42@example.org" || !v.Published || v.Pattern != "" || v.Evidence[0].URL != "https://example.org/team" {
		t.Fatal(v)
	}
}

func TestFooterPublication(t *testing.T) {
	const u = "https://example.org/"
	f := nettest.New().AddHTML(u, `<footer>alex.smith@example.org <a href="mailto:a.smith@example.org?subject=Hi">Contact</a>
		<a hidden href="mailto:alex@example.org">Hidden</a><template>asmith@example.org</template>
		<script>smith@example.org</script><style>alex_smith@example.org</style></footer>`)
	items := candidates(c.Input{Args: map[string]any{"name": "Alex Smith", "domain": "example.org"}})
	rank(items, []page{scan(t.Context(), f, u, "Alex Smith")}, nil)
	for _, item := range items {
		want := item.Email == "alex.smith@example.org" || item.Email == "a.smith@example.org"
		if item.Published != want || want && !slices.ContainsFunc(item.Evidence, func(e c.Evidence) bool {
			return e.Field == "email" && e.Method == c.MethodHTML && e.URL == u
		}) {
			t.Fatal(item)
		}
	}
}

func TestPublishedAndInferred(t *testing.T) {
	f := nettest.New()
	for _, path := range paths {
		f.AddHTML("https://example.org"+path, "")
	}
	f.AddHTML("https://example.org/team", `<a href="mailto:Alex_Smith@example.org">Contact</a><p>jane.doe@example.org</p><p>smith@example.org.evil</p><script>asmith@example.org</script>`)
	f.AddSearch(`"@example.org"`, c.SearchHit{URL: "https://example.org/press", Snippet: "Reach a.smith@example.org for comment", Engine: "ddg"})
	in := c.Input{Args: map[string]any{"name": "Alex Smith", "domain": "example.org", "verify": false, "no-pgp": true}}
	r := (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if r.Count != 5 || f.Count("http") != 7 || f.Count("dns") != 0 || f.Count("smtp") != 0 || f.Count("search") != 1 {
		t.Fatal(r)
	}
	for i, x := range r.Items {
		v := x.(c.EmailCandidate)
		if i < 2 {
			if v.Status != "published" || !v.Published || !slices.ContainsFunc(v.Evidence, func(ev c.Evidence) bool {
				return ev.Field == "email" && ev.URL != "" && strings.EqualFold(ev.Value, v.Email)
			}) {
				t.Fatal(v)
			}
		} else if v.Status != "inferred" || v.Published || v.Check != nil {
			t.Fatal(v)
		}
	}
	if r.Items[2].(c.EmailCandidate).Email != "alex.smith@example.org" {
		t.Fatal(r)
	}
	in.Args["verify"] = true
	in.NoIndex = true
	f.AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "mx.example.org"}}})
	f.AddSMTP("example.org", c.SMTPResult{Reason: "sender_ip_blocked"})
	in.Args["no-gravatar"] = true
	r = (Engine{Kind: "find"}).Run(t.Context(), in, f.Env())
	if f.Count("smtp") != 1 || f.Count("search") != 1 || r.Items[0].(c.EmailCandidate).Check.Verdict != "unknown" {
		t.Fatal(r)
	}
}
