package app

import "github.com/chrisblaschke/wirecall/internal/engines/seo"

func init() {
	for _, k := range []string{"audit", "dns", "headers"} {
		Register(seo.Engine{Kind: k})
	}
}
