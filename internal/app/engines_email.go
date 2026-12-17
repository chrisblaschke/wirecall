package app

import (
	"github.com/chrisblaschke/wirecall/internal/engines/email"
	"github.com/chrisblaschke/wirecall/internal/engines/websearch"
)

func init() {
	for _, kind := range []string{"find", "verify"} {
		Register(email.Engine{Kind: kind, Index: websearch.Sources()})
	}
}
