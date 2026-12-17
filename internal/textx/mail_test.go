package textx

import (
	"testing"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestMailProvider(t *testing.T) {
	for _, tt := range []struct{ domain, mx, want string }{
		{"gmail.com", "GMAIL-SMTP-IN.L.GOOGLE.COM.", "Gmail"},
		{"example.org", "aspmx.l.google.com", "Google Workspace"},
		{"example.org", "smtp.google.com", "Google Workspace"},
		{"example.org", "alt1.googlemail.com", "Google Workspace"},
		{"example.org", "x.mail.protection.outlook.com", "Microsoft 365"},
		{"example.org", "mx01.mail.icloud.com", "iCloud"},
		{"example.org", "in1-smtp.messagingengine.com", "Fastmail"},
		{"example.org", "mail.protonmail.ch", "Proton Mail"},
		{"example.org", "route1.mx.cloudflare.net", "Cloudflare"},
		{"example.org", "notgoogle.com", ""},
		{"example.org", "smtp.google.com.example.org", ""},
	} {
		if got := MailProvider(tt.domain, []contracts.MXRecord{{Host: tt.mx}}); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.mx, got, tt.want)
		}
	}
}
