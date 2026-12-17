package app

import (
	"github.com/chrisblaschke/wirecall/internal/engines/linkedin"
	"github.com/chrisblaschke/wirecall/internal/engines/websearch"
)

func init() {
	for _, kind := range []string{"profile", "company", "search", "jobs", "job"} {
		Register(linkedin.Engine{Kind: kind, Index: websearch.Sources()})
	}
}
