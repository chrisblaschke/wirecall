package app

import (
	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/engines/company"
	"github.com/chrisblaschke/wirecall/internal/engines/email"
	"github.com/chrisblaschke/wirecall/internal/engines/linkedin"
	"github.com/chrisblaschke/wirecall/internal/engines/people"
	"github.com/chrisblaschke/wirecall/internal/engines/seo"
	"github.com/chrisblaschke/wirecall/internal/engines/social"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
	"github.com/chrisblaschke/wirecall/internal/engines/websearch"
)

func init() {
	index := websearch.Sources()

	Register(websearch.Engine{})
	Register(webpage.Scrape)
	Register(webpage.Map)
	Register(webpage.Links)
	SetSearcherFactory(func(net contracts.Net, backend *config.SearchBackend) contracts.WebSearcher {
		s := &websearch.Searcher{Net: net}
		if backend != nil {
			s.Kind = string(backend.Kind)
			s.BaseURL = backend.URL("")
		}
		return s
	})

	for _, kind := range []string{"enrich", "jobs", "tech", "filings"} {
		Register(company.Engine{Kind: kind})
	}
	for _, kind := range []string{"find", "verify"} {
		Register(email.Engine{Kind: kind, Index: index})
	}
	for _, kind := range []string{"profile", "company", "search", "jobs", "job"} {
		Register(linkedin.Engine{Kind: kind, Index: index})
	}
	for _, kind := range []string{"find", "enrich"} {
		Register(people.Engine{Kind: kind, Index: index})
	}
	for _, kind := range []string{"audit", "dns", "headers", "subdomains"} {
		Register(seo.Engine{Kind: kind})
	}
	for _, e := range social.Engines(index) {
		Register(e)
	}
}
