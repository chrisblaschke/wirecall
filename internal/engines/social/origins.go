// Package social reads public posts, feeds, and search indexes.
package social

import c "github.com/chrisblaschke/wirecall/internal/contracts"

const (
	algolia  = "https://hn.algolia.com"
	firebase = "https://hacker-news.firebaseio.com"
	youtube  = "https://www.youtube.com"
	gdelt    = "https://api.gdeltproject.org"
	gnews    = "https://news.google.com"
	bsky     = "https://api.bsky.app"
)

func source(id, origin, what string) c.SourceSpec {
	return c.SourceSpec{ID: id, Origins: []string{origin}, Sends: []string{what}, Default: true}
}
