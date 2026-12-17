package app

import "github.com/chrisblaschke/wirecall/internal/engines/company"

func init() {
	for _, kind := range []string{"enrich", "jobs", "tech", "filings"} {
		Register(company.Engine{Kind: kind})
	}
}
