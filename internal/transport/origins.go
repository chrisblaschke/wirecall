package transport

// Origins the transport itself knows by name. Engines still have to declare
// them in a SourceSpec before the session will contact them; these entries
// only decide where credentials go and where DoH queries are sent.
const originGitHubAPI = "https://api.github.com"

var secOrigins = []string{"https://www.sec.gov", "https://data.sec.gov"}

// dohOrigins maps DNSQuery.DoH to an RFC 8484 endpoint on port 443.
var dohOrigins = map[string]string{
	"google":     "https://dns.google",
	"cloudflare": "https://cloudflare-dns.com",
	"quad9":      "https://dns.quad9.net",
}
