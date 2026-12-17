// Package seo checks site publishing, search indexing, and mail configuration.
package seo

import c "github.com/chrisblaschke/wirecall/internal/contracts"

const (
	crtshOrigin       = "https://crt.sh"
	certspotterOrigin = "https://api.certspotter.com"
	waybackOrigin     = "https://web.archive.org"
)

var resolvers = []c.SourceSpec{
	{ID: "google", Origins: []string{"https://dns.google"}, Sends: []string{"domain and DNS record type"}},
	{ID: "cloudflare", Origins: []string{"https://cloudflare-dns.com"}, Sends: []string{"domain and DNS record type"}},
	{ID: "quad9", Origins: []string{"https://dns.quad9.net"}, Sends: []string{"domain and DNS record type"}},
}

var subdomainSources = []c.SourceSpec{
	{ID: "crtsh", Origins: []string{crtshOrigin}, Sends: []string{"target domain name"}, Default: true},
	{ID: "certspotter", Origins: []string{certspotterOrigin}, Sends: []string{"target domain name"}, Default: true},
	{ID: "wayback", Origins: []string{waybackOrigin}, Sends: []string{"target domain name"}, Default: true},
}
