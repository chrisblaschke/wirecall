// Package company joins public company pages, job boards and legal registries.
package company

import c "github.com/chrisblaschke/wirecall/internal/contracts"

const (
	wiki       = "https://www.wikidata.org"
	archive    = "https://web.archive.org"
	github     = "https://api.github.com"
	linkedin   = "https://www.linkedin.com"
	greenhouse = "https://boards-api.greenhouse.io"
	lever      = "https://api.lever.co"
	ashby      = "https://api.ashbyhq.com"
	workable   = "https://apply.workable.com"
	smart      = "https://api.smartrecruiters.com"
	recruitee  = "https://*.recruitee.com"
	workday    = "https://*.myworkdayjobs.com"
	hn         = "https://hn.algolia.com"
	sec        = "https://www.sec.gov"
	secData    = "https://data.sec.gov"
	gleif      = "https://api.gleif.org"
)

func source(id, what string, origins ...string) c.SourceSpec {
	return c.SourceSpec{ID: id, Sends: []string{what}, Origins: origins, Default: true}
}

var registries = []c.SourceSpec{source("sec-edgar", "public ticker list, CIK and configured SEC contact", sec, secData), source("gleif", "legal name or LEI", gleif)}
var boards = []c.SourceSpec{
	source("greenhouse", "board slug", greenhouse), source("lever", "board slug", lever), source("ashby", "board slug", ashby),
	source("workable", "board slug", workable), source("smartrecruiters", "board slug", smart),
	source("recruitee", "board slug", recruitee), source("workday", "public careers page path", workday),
}
