// Package seo checks site publishing, search indexing, and mail configuration.
package seo

import c "github.com/chrisblaschke/wirecall/internal/contracts"

var resolvers = []c.SourceSpec{
	{ID: "google", Origins: []string{"https://dns.google"}, Sends: []string{"domain and DNS record type"}},
	{ID: "cloudflare", Origins: []string{"https://cloudflare-dns.com"}, Sends: []string{"domain and DNS record type"}},
	{ID: "quad9", Origins: []string{"https://dns.quad9.net"}, Sends: []string{"domain and DNS record type"}},
}
