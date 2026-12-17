// Package textx contains pure text, ranking and URL helpers.
package textx

import (
	"net/url"
	"strings"
)

// CanonicalURL strips fragments and tracking parameters without conflating
// path case, escaped slashes or repeated query values. Invalid URLs return "".
func CanonicalURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	u.Host = strings.ToLower(u.Host)
	if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	u.Fragment = ""
	u.RawFragment = ""
	u.ForceQuery = false
	if q, err := url.ParseQuery(u.RawQuery); err == nil {
		for k := range q {
			key := strings.ToLower(k)
			if strings.HasPrefix(key, "utm_") || key == "fbclid" || key == "gclid" || key == "msclkid" || key == "dclid" {
				delete(q, k)
			}
		}
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// URLKey is for comparisons only; fetch the real scheme and path.
func URLKey(raw string) string {
	s := CanonicalURL(raw)
	if s == "" {
		return ""
	}
	u, _ := url.Parse(s)
	u.Scheme = "https"
	u.Host = strings.TrimPrefix(u.Host, "www.")
	if strings.HasSuffix(u.EscapedPath(), "/") {
		u.Path = strings.TrimSuffix(u.Path, "/")
		u.RawPath = strings.TrimSuffix(u.RawPath, "/")
	}
	return u.String()
}

// Multi-label registration and tenant boundaries used by both the engines
// and transport. This is a curated subset, not a complete public suffix list.
// Add the shared suffix, never an individual tenant.
var sharedSuffix = func() map[string]bool {
	m := make(map[string]bool)
	for _, suffix := range strings.Fields(`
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
		readthedocs.io substack.com medium.com
	`) {
		m[suffix] = true
	}
	return m
}()

// Site returns the registrable domain or tenant of a host. An address is
// its own site. Neither a suffix nor its www alias can define a site.
func Site(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if strings.Contains(host, ":") || strings.Count(host, ".") == 3 && strings.Trim(host, "0123456789.") == "" {
		return host
	}
	if sharedSuffix[host] {
		return ""
	}
	for {
		label, rest, ok := strings.Cut(host, ".")
		if !ok || label == "" || rest == "" {
			return ""
		}
		if sharedSuffix[rest] || !strings.Contains(rest, ".") {
			if label == "www" {
				return ""
			}
			return host
		}
		host = rest
	}
}

func SameSite(host, seed string) bool {
	s := Site(seed)
	return s != "" && Site(host) == s
}
