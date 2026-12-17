package app

import (
	"github.com/chrisblaschke/wirecall/internal/engines/social"
	"github.com/chrisblaschke/wirecall/internal/engines/websearch"
)

func init() {
	for _, e := range social.Engines(websearch.Sources()) {
		Register(e)
	}
}
