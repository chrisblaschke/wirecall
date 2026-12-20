// Package textx contains pure text, ranking and URL helpers.
package textx

import (
	"net/url"
	"strings"
)

// CanonicalURL strips fragments and tracking parameters without conflating
// path case, escaped slashes or repeated query values. Invalid URLs return "".
func CanonicalURL(raw string) string {
	if u := canonical(raw); u != nil {
		return u.String()
	}
	return ""
}

func canonical(raw string) *url.URL {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil
	}
	u.Host = strings.ToLower(u.Host)
	if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.ForceQuery = false
	if u.RawQuery == "" {
		return u
	}
	if q, err := url.ParseQuery(u.RawQuery); err == nil {
		for k := range q {
			key := strings.ToLower(k)
			if strings.HasPrefix(key, "utm_") || key == "fbclid" || key == "gclid" || key == "msclkid" || key == "dclid" {
				delete(q, k)
			}
		}
		u.RawQuery = q.Encode()
	}
	return u
}

// URLKey is for comparisons only; fetch the real scheme and path.
func URLKey(raw string) string {
	if u := canonical(raw); u != nil {
		return urlKey(*u)
	}
	return ""
}

func urlKey(u url.URL) string {
	u.Scheme = "https"
	u.Host = strings.TrimPrefix(u.Host, "www.")
	if strings.HasSuffix(u.EscapedPath(), "/") {
		u.Path = strings.TrimSuffix(u.Path, "/")
		u.RawPath = strings.TrimSuffix(u.RawPath, "/")
	}
	return u.String()
}

// ContainsFold reports whether a list contains a case-insensitive match.
func ContainsFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(item, want) {
			return true
		}
	}
	return false
}

// WordSet builds a membership table from whitespace-separated words.
func WordSet(s string) map[string]bool {
	words := strings.Fields(s)
	m := make(map[string]bool, len(words))
	for _, word := range words {
		m[word] = true
	}
	return m
}

// Multi-label registration and tenant boundaries used by both the engines
// and transport. This is a curated subset, not a complete public suffix list.
// Add the shared suffix, never an individual tenant.
var sharedSuffix = WordSet(`
		co.uk org.uk ac.uk gov.uk net.uk me.uk ltd.uk plc.uk sch.uk nhs.uk police.uk
		com.au net.au org.au edu.au gov.au asn.au id.au
		co.jp ne.jp or.jp go.jp ac.jp ad.jp ed.jp gr.jp lg.jp
		com.br org.br net.br gov.br edu.br
		co.nz org.nz govt.nz net.nz ac.nz school.nz
		co.in org.in net.in gov.in ac.in edu.in res.in
		com.cn org.cn net.cn gov.cn edu.cn ac.cn
		co.za org.za gov.za net.za ac.za
		co.kr or.kr go.kr ne.kr ac.kr
		com.sg org.sg gov.sg net.sg edu.sg
		com.hk org.hk gov.hk net.hk edu.hk
		com.tw org.tw gov.tw net.tw edu.tw
		com.mx org.mx gob.mx net.mx edu.mx
		com.ar org.ar gob.ar net.ar edu.ar
		com.tr org.tr gov.tr net.tr edu.tr
		co.il org.il gov.il net.il ac.il
		co.id or.id go.id net.id ac.id
		com.my org.my gov.my net.my edu.my
		com.ph org.ph gov.ph net.ph edu.ph
		com.vn org.vn gov.vn net.vn edu.vn
		com.ua org.ua gov.ua net.ua edu.ua
		com.pl org.pl gov.pl net.pl edu.pl
		co.th or.th go.th ac.th in.th
		com.co org.co gov.co net.co edu.co
		com.pe org.pe gob.pe net.pe edu.pe
		com.ng org.ng gov.ng net.ng edu.ng
		co.ke or.ke go.ke ac.ke ne.ke
		com.eg org.eg gov.eg net.eg edu.eg
		com.sa org.sa gov.sa net.sa edu.sa
		co.ae org.ae gov.ae net.ae ac.ae sch.ae mil.ae eu.org

		github.io gitlab.io pages.dev vercel.app netlify.app herokuapp.com
		appspot.com cloudfront.net s3.amazonaws.com azurewebsites.net
		web.app firebaseapp.com fly.dev onrender.com workers.dev
		readthedocs.io substack.com medium.com blogspot.com myshopify.com
		webflow.io r2.dev trycloudflare.com deno.dev azurestaticapps.net
		elasticbeanstalk.com githubusercontent.com amazonaws.com
`)

// IsPublicSuffix rejects single labels and known shared namespaces. The
// list is only a denylist: a missing entry never widens a seed's scope.
func IsPublicSuffix(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return !strings.Contains(host, ".") || sharedSuffix[host]
}

func hasEmptyLabel(host string) bool {
	return strings.HasPrefix(host, ".") || strings.Contains(host, "..") || strings.HasSuffix(host, ".")
}

func address(host string) bool {
	return strings.Contains(host, ":") || strings.Count(host, ".") == 3 && strings.Trim(host, "0123456789.") == ""
}

// Site normalizes a seed, dropping only its leading www label. Neither
// a public suffix nor its www alias can define a site.
func Site(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if address(host) {
		return host
	}
	host = strings.TrimPrefix(host, "www.")
	if IsPublicSuffix(host) || hasEmptyLabel(host) {
		return ""
	}
	return host
}

// WithinSite matches a normalized host against an already normalized seed.
// Do not strip www again: www.www.example.com seeds www.example.com only.
func WithinSite(host, seed string) bool {
	if address(seed) {
		return host == seed
	}
	if IsPublicSuffix(seed) || hasEmptyLabel(host) {
		return false
	}
	return host == seed || strings.HasSuffix(host, "."+seed)
}

// SameSite is directional: the host must be the seed or a descendant.
func SameSite(host, seed string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return WithinSite(host, Site(seed))
}
