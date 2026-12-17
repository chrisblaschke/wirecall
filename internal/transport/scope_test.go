package transport

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestTenantScope(t *testing.T) {
	for _, suffix := range strings.Fields(`
		co.uk org.uk ac.uk gov.uk com.au gov.au co.jp ne.jp com.br govt.nz co.in
		com.cn co.za co.kr com.sg com.hk com.tw gob.mx com.ar com.tr co.il co.id
		com.my com.ph com.vn com.ua com.pl co.th com.co com.pe com.ng co.ke com.eg
		com.sa co.ae ac.ae eu.org github.io gitlab.io pages.dev vercel.app
		netlify.app herokuapp.com appspot.com cloudfront.net s3.amazonaws.com
		azurewebsites.net web.app firebaseapp.com fly.dev onrender.com workers.dev
		readthedocs.io substack.com medium.com
	`) {
		a, b := "a."+suffix, "b."+suffix
		if site("shop."+a) != a || !withinSite("shop."+a, a) || withinSite(b, a) || withinSite(a, suffix) {
			t.Errorf("incorrect tenant boundary at %s", suffix)
		}
		for _, scope := range []contracts.ScopePolicy{contracts.ScopeSameSite, contracts.ScopeSeedOnly} {
			s := session(t, spec(contracts.DirectedSpec{Scope: scope}), "", nil, publicIP)
			for _, host := range []string{suffix, "www." + suffix} {
				if s.addSeed(host, false) || s.addSeed(host, true) {
					t.Errorf("%s accepted suffix %s", scope, host)
				}
			}
			if !s.addSeed("shop."+a, true) || s.seedFor("shop."+a) == "" || s.seedFor(b) != "" || s.dnsInScope(b) {
				t.Errorf("%s failed to isolate %s: seeds %v", scope, a, s.seeds)
			}
			if (s.seedFor(a) != "") != (scope == contracts.ScopeSameSite) {
				t.Errorf("%s unexpected scope for %s", scope, a)
			}
		}
	}
}

func TestRedirectCannotSeedSharedSuffix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+strings.TrimPrefix(r.URL.Path, "/"), http.StatusFound)
	}))
	defer srv.Close()
	for _, dest := range []string{"co.uk", "www.co.uk", "com.au", "github.io", "www.github.io", "s3.amazonaws.com"} {
		s := session(t, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite, AllowHTTP: true}), "acme.com", srv, publicIP)
		if _, err := s.Fetch(t.Context(), contracts.HTTPRequest{URL: "http://acme.com/" + dest}); kindOf(err) != contracts.ErrScope || len(s.seeds) != 1 || s.Summary().HTTP != 1 {
			t.Errorf("redirect to %s: %v, seeds %v, requests %d", dest, err, s.seeds, s.Summary().HTTP)
		}
	}
}

func BenchmarkScopeCheck(b *testing.B) {
	s := session(b, spec(contracts.DirectedSpec{Scope: contracts.ScopeSameSite}), "www.acme.co.uk", nil, publicIP)
	for b.Loop() {
		if s.seedFor("shop.acme.co.uk") == "" || s.seedFor("other.co.uk") != "" {
			b.Fatal("wrong scope")
		}
	}
}
