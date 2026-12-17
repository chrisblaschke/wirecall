package app

import (
	"github.com/chrisblaschke/wirecall/internal/engines/people"
	"github.com/chrisblaschke/wirecall/internal/engines/websearch"
)

func init() {
	for _, kind := range []string{"find", "enrich"} {
		Register(people.Engine{Kind: kind, Index: websearch.Sources()})
	}
}
