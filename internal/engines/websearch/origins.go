// Package websearch provides direct public indexes and a user-configured search backend.
package websearch

import "github.com/chrisblaschke/wirecall/internal/contracts"

const (
	bing = "https://www.bing.com"
	ddg  = "https://html.duckduckgo.com"
	wiki = "https://en.wikipedia.org"
	news = "https://news.google.com"
)

// Sources is also used by engines that call Env.Search.
func Sources() []contracts.SourceSpec {
	var out []contracts.SourceSpec
	for _, s := range []struct{ name, origin string }{{"bing", bing}, {"ddg", ddg}, {"wikipedia", wiki}, {"news", news}} {
		out = append(out, contracts.SourceSpec{ID: "index." + s.name, Origins: []string{s.origin}, Sends: []string{"your search query and search filters"}, Default: s.name != "news", Index: true})
	}
	return out
}
