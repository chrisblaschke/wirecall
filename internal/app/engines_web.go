package app

import (
	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
	"github.com/chrisblaschke/wirecall/internal/engines/websearch"
)

func init() {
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
}
