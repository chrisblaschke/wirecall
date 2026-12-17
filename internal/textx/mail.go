package textx

import (
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// MailProvider labels the first recognized MX by preference. Match DNS
// labels, not substrings: notgoogle.com is not a Google host.
func MailProvider(domain string, mx []contracts.MXRecord) string {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	var provider string
	var pref uint16
	for _, m := range mx {
		if provider != "" && pref <= m.Pref {
			continue
		}
		host := strings.TrimSuffix(strings.ToLower(m.Host), ".")
		switch {
		case SameSite(host, "google.com"), SameSite(host, "googlemail.com"):
			provider = "Google Workspace"
			if domain == "gmail.com" || domain == "googlemail.com" {
				provider = "Gmail"
			}
		case SameSite(host, "protection.outlook.com"):
			provider = "Microsoft 365"
		case SameSite(host, "mail.icloud.com"):
			provider = "iCloud"
		case SameSite(host, "messagingengine.com"):
			provider = "Fastmail"
		case SameSite(host, "protonmail.ch"):
			provider = "Proton Mail"
		case SameSite(host, "mx.cloudflare.net"):
			provider = "Cloudflare"
		case SameSite(host, "zoho.com"):
			provider = "Zoho Mail"
		default:
			continue
		}
		pref = m.Pref
	}
	return provider
}
