package contracts

// Structured records returned in EngineResult.Items. Rules for every record
// that carries Confidence and Evidence:
//   - Confidence is 0..1 for the record as a whole.
//   - Every populated field is backed by at least one Evidence entry.
//   - A field nothing supports is left empty, never guessed.

// Evidence methods.
const (
	MethodJSONLD       = "jsonld"
	MethodHTML         = "html"
	MethodAPI          = "api"
	MethodIndexSnippet = "index_snippet"
	MethodPattern      = "pattern"
	MethodDNS          = "dns"
	MethodSMTP         = "smtp"
)

// Evidence records where one field value came from.
type Evidence struct {
	Field  string `json:"field"` // dot path in the record, e.g. "experience[0].title"
	Value  string `json:"value,omitempty"`
	Source string `json:"source"` // SourceSpec.ID or "directed"
	URL    string `json:"url,omitempty"`
	Method string `json:"method"` // Method* constant
}

// Person is a public professional profile.
type Person struct {
	Name        string            `json:"name"`
	FirstName   string            `json:"first_name,omitempty"`
	LastName    string            `json:"last_name,omitempty"`
	Headline    string            `json:"headline,omitempty"`
	Title       string            `json:"title,omitempty"`
	Company     string            `json:"company,omitempty"`
	Location    string            `json:"location,omitempty"`
	About       string            `json:"about,omitempty"`
	ImageURL    string            `json:"image_url,omitempty"`
	LinkedInURL string            `json:"linkedin_url,omitempty"`
	Website     string            `json:"website,omitempty"`
	Profiles    map[string]string `json:"profiles,omitempty"` // github, x, orcid, keybase, mastodon...
	SameAs      []string          `json:"same_as,omitempty"`
	Emails      []string          `json:"emails,omitempty"` // only addresses published by a source
	Followers   int               `json:"followers,omitempty"`
	Connections string            `json:"connections,omitempty"` // "500+"
	Experience  []ExperienceItem  `json:"experience,omitempty"`
	Education   []EducationItem   `json:"education,omitempty"`
	Skills      []string          `json:"skills,omitempty"`
	Languages   []string          `json:"languages,omitempty"`
	Confidence  float64           `json:"confidence"`
	Evidence    []Evidence        `json:"evidence"`
}

// ExperienceItem dates are YYYY or YYYY-MM as published; End empty means present.
type ExperienceItem struct {
	Title       string `json:"title,omitempty"`
	Company     string `json:"company,omitempty"`
	CompanyURL  string `json:"company_url,omitempty"`
	Location    string `json:"location,omitempty"`
	Start       string `json:"start,omitempty"`
	End         string `json:"end,omitempty"`
	Description string `json:"description,omitempty"`
}

type EducationItem struct {
	School string `json:"school,omitempty"`
	Degree string `json:"degree,omitempty"`
	Field  string `json:"field,omitempty"`
	Start  string `json:"start,omitempty"`
	End    string `json:"end,omitempty"`
}

// Company is a merged organization profile.
type Company struct {
	Name         string            `json:"name"`
	Domain       string            `json:"domain,omitempty"`
	URL          string            `json:"url,omitempty"`
	Description  string            `json:"description,omitempty"`
	Industry     string            `json:"industry,omitempty"`
	Specialties  string            `json:"specialties,omitempty"`
	Founded      string            `json:"founded,omitempty"`
	Size         string            `json:"size,omitempty"` // "1001-5000 employees" as published
	Employees    int               `json:"employees,omitempty"`
	Headquarters string            `json:"headquarters,omitempty"`
	Locations    []string          `json:"locations,omitempty"`
	LinkedInURL  string            `json:"linkedin_url,omitempty"`
	Followers    int               `json:"followers,omitempty"`
	Socials      map[string]string `json:"socials,omitempty"`
	LogoURL      string            `json:"logo_url,omitempty"`
	MailProvider string            `json:"mail_provider,omitempty"`
	Tech         []TechSignal      `json:"tech,omitempty"`
	Ticker       string            `json:"ticker,omitempty"`
	CIK          string            `json:"cik,omitempty"`
	LEI          string            `json:"lei,omitempty"`
	WikidataID   string            `json:"wikidata_id,omitempty"`
	OpenJobs     int               `json:"open_jobs,omitempty"`
	ATS          string            `json:"ats,omitempty"`
	Subdomains   int               `json:"subdomains,omitempty"`
	FirstSeen    string            `json:"first_seen,omitempty"` // earliest Wayback capture
	Confidence   float64           `json:"confidence"`
	Evidence     []Evidence        `json:"evidence"`
}

// Job is one posting from LinkedIn guest search, an ATS API or HN.
type Job struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Company     string     `json:"company,omitempty"`
	CompanyURL  string     `json:"company_url,omitempty"`
	Location    string     `json:"location,omitempty"`
	Workplace   string     `json:"workplace,omitempty"`  // remote|hybrid|onsite
	Employment  string     `json:"employment,omitempty"` // full|part|contract|temp|intern|volunteer
	Level       string     `json:"level,omitempty"`
	Department  string     `json:"department,omitempty"`
	Industries  string     `json:"industries,omitempty"`
	PostedAt    string     `json:"posted_at,omitempty"` // RFC 3339 or YYYY-MM-DD
	URL         string     `json:"url"`
	ApplyURL    string     `json:"apply_url,omitempty"`
	Description string     `json:"description,omitempty"`
	SalaryMin   float64    `json:"salary_min,omitempty"`
	SalaryMax   float64    `json:"salary_max,omitempty"`
	Currency    string     `json:"currency,omitempty"`
	SalaryUnit  string     `json:"salary_unit,omitempty"` // year|month|hour
	Source      string     `json:"source"`                // linkedin|greenhouse|lever|ashby|workable|smartrecruiters|recruitee|workday|hn
	Confidence  float64    `json:"confidence"`
	Evidence    []Evidence `json:"evidence,omitempty"`
}

// PageLink is one outgoing link on a Page.
type PageLink struct {
	URL      string `json:"url"`
	Text     string `json:"text,omitempty"`
	Rel      string `json:"rel,omitempty"`
	Internal bool   `json:"internal"`
	Status   int    `json:"status,omitempty"` // filled by --check
}

// Page.Blocked values for upstream refusals and client-side shells.
const (
	BlockedChallengeRequired = "challenge_required"
	BlockedWalled            = "walled"
	BlockedJSShell           = "js_shell"
	BlockedRateLimited       = "rate_limited"
)

// Page is a scraped document. Content is in Format (markdown|text|html|json).
type Page struct {
	URL         string              `json:"url"`
	FinalURL    string              `json:"final_url,omitempty"`
	Status      int                 `json:"status"`
	ContentType string              `json:"content_type,omitempty"`
	Title       string              `json:"title,omitempty"`
	Description string              `json:"description,omitempty"`
	Lang        string              `json:"lang,omitempty"`
	Canonical   string              `json:"canonical,omitempty"`
	Published   string              `json:"published,omitempty"`
	Format      string              `json:"format,omitempty"`
	Content     string              `json:"content,omitempty"`
	Excerpt     string              `json:"excerpt,omitempty"` // --objective passages
	WordCount   int                 `json:"word_count,omitempty"`
	Meta        map[string]string   `json:"meta,omitempty"` // og:*, twitter:*, robots...
	JSONLD      []map[string]any    `json:"jsonld,omitempty"`
	Selected    map[string][]string `json:"selected,omitempty"` // --select name=css
	Links       []PageLink          `json:"links,omitempty"`
	Removed     map[string]int      `json:"removed,omitempty"` // sanitizer counts
	Truncated   bool                `json:"truncated,omitempty"`
	Blocked     string              `json:"blocked,omitempty"` // challenge_required|walled|js_shell|rate_limited
}

// Email verdicts.
const (
	VerdictDeliverable   = "deliverable"
	VerdictUndeliverable = "undeliverable"
	VerdictRisky         = "risky" // catch-all
	VerdictUnknown       = "unknown"
)

// EmailCheck is the result of `email verify`.
type EmailCheck struct {
	Email        string     `json:"email"`
	Verdict      string     `json:"verdict"`
	Reason       string     `json:"reason,omitempty"` // mailbox_missing, catch_all, sender_ip_blocked, smtp_unreachable, no_mx...
	Domain       string     `json:"domain"`
	SyntaxValid  bool       `json:"syntax_valid"`
	MX           []string   `json:"mx,omitempty"`
	SPF          string     `json:"spf,omitempty"`
	DMARC        string     `json:"dmarc,omitempty"`
	MailProvider string     `json:"mail_provider,omitempty"`
	Disposable   bool       `json:"disposable"`
	Role         bool       `json:"role"`
	FreeProvider bool       `json:"free_provider"`
	CatchAll     *bool      `json:"catch_all,omitempty"` // nil: not tested
	SMTPCode     int        `json:"smtp_code,omitempty"`
	Gravatar     bool       `json:"gravatar,omitempty"`
	PGPKey       bool       `json:"pgp_key,omitempty"`
	Confidence   float64    `json:"confidence"`
	Evidence     []Evidence `json:"evidence"`
}

// EmailCandidate is one guess from `email find`.
type EmailCandidate struct {
	Email      string      `json:"email"`
	Status     string      `json:"status,omitempty"`  // published|inferred
	Pattern    string      `json:"pattern,omitempty"` // "{first}.{last}"
	Published  bool        `json:"published"`         // seen verbatim on a page
	Check      *EmailCheck `json:"check,omitempty"`   // with --verify
	Confidence float64     `json:"confidence"`
	Evidence   []Evidence  `json:"evidence"`
}

// SocialPost is one item from HN, YouTube, news, Reddit or Bluesky.
type SocialPost struct {
	Platform    string     `json:"platform"` // hn|youtube|news|reddit|bluesky
	ID          string     `json:"id,omitempty"`
	URL         string     `json:"url"`
	Title       string     `json:"title,omitempty"`
	Text        string     `json:"text,omitempty"`
	Author      string     `json:"author,omitempty"`
	AuthorURL   string     `json:"author_url,omitempty"`
	Channel     string     `json:"channel,omitempty"` // YouTube channel, subreddit, news outlet
	PublishedAt string     `json:"published_at,omitempty"`
	Points      int        `json:"points,omitempty"`
	Comments    int        `json:"comments,omitempty"`
	Views       int64      `json:"views,omitempty"`
	Duration    string     `json:"duration,omitempty"`
	Evidence    []Evidence `json:"evidence,omitempty"`
}

// Finding severities.
const (
	FindingError   = "error"
	FindingWarning = "warning"
	FindingInfo    = "info"
	FindingPass    = "pass"
)

// SEOFinding is one check result. ID is stable, e.g. "meta.title.missing".
type SEOFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Category string `json:"category"` // meta|content|links|headers|tls|robots|sitemap|schema|dns
	Message  string `json:"message"`
	Value    string `json:"value,omitempty"`
	URL      string `json:"url,omitempty"`
	Fix      string `json:"fix,omitempty"`
}

// SEOReport is the `seo audit` item.
type SEOReport struct {
	URL      string         `json:"url"`
	FinalURL string         `json:"final_url,omitempty"`
	Status   int            `json:"status"`
	Score    int            `json:"score"` // 0..100
	Title    string         `json:"title,omitempty"`
	Counts   map[string]int `json:"counts,omitempty"` // findings per severity
	Findings []SEOFinding   `json:"findings"`
	Headers  *HeaderReport  `json:"headers,omitempty"`
	DNS      *DNSReport     `json:"dns,omitempty"`
	Page     *Page          `json:"page,omitempty"`
}

// DNSReport is the `seo dns` item. NotChecked lists record types that need --doh.
type DNSReport struct {
	Domain       string            `json:"domain"`
	A            []string          `json:"a,omitempty"`
	AAAA         []string          `json:"aaaa,omitempty"`
	CNAME        string            `json:"cname,omitempty"`
	NS           []string          `json:"ns,omitempty"`
	MX           []MXRecord        `json:"mx,omitempty"`
	TXT          []string          `json:"txt,omitempty"`
	SPF          string            `json:"spf,omitempty"`
	DMARC        string            `json:"dmarc,omitempty"`
	DKIM         map[string]string `json:"dkim,omitempty"` // selector -> record
	CAA          []string          `json:"caa,omitempty"`
	SOA          string            `json:"soa,omitempty"`
	MailProvider string            `json:"mail_provider,omitempty"`
	Services     []TechSignal      `json:"services,omitempty"` // from SPF includes and verification TXT
	NotChecked   []string          `json:"not_checked,omitempty"`
	Findings     []SEOFinding      `json:"findings,omitempty"`
}

// SubdomainRecord is one `seo subdomains` item.
type SubdomainRecord struct {
	Name      string   `json:"name"`
	Sources   []string `json:"sources"` // crtsh, certspotter, wayback
	FirstSeen string   `json:"first_seen,omitempty"`
	LastSeen  string   `json:"last_seen,omitempty"`
	Resolves  *bool    `json:"resolves,omitempty"` // nil without --resolve
	IPs       []string `json:"ips,omitempty"`
}

// HeaderReport is the `seo headers` item.
type HeaderReport struct {
	URL      string            `json:"url"`
	FinalURL string            `json:"final_url,omitempty"`
	Status   int               `json:"status"`
	Chain    []string          `json:"chain,omitempty"` // redirect hops
	Headers  map[string]string `json:"headers,omitempty"`
	Missing  []string          `json:"missing,omitempty"` // absent security headers
	Server   string            `json:"server,omitempty"`
	TLS      *TLSInfo          `json:"tls,omitempty"`
	Findings []SEOFinding      `json:"findings,omitempty"`
}

// TechSignal is one detected technology or SaaS service.
type TechSignal struct {
	Name       string     `json:"name"`
	Category   string     `json:"category,omitempty"`
	Version    string     `json:"version,omitempty"`
	Confidence float64    `json:"confidence"`
	Evidence   []Evidence `json:"evidence,omitempty"`
}

// FilingRecord is one `company filings` item from SEC EDGAR or GLEIF.
type FilingRecord struct {
	Registry   string         `json:"registry"` // sec|gleif
	Company    string         `json:"company"`
	CIK        string         `json:"cik,omitempty"`
	LEI        string         `json:"lei,omitempty"`
	Ticker     string         `json:"ticker,omitempty"`
	Form       string         `json:"form,omitempty"`
	FiledAt    string         `json:"filed_at,omitempty"`
	ReportDate string         `json:"report_date,omitempty"`
	Accession  string         `json:"accession,omitempty"`
	URL        string         `json:"url,omitempty"`
	Summary    string         `json:"summary,omitempty"`
	Facts      map[string]any `json:"facts,omitempty"` // --facts XBRL values
	Evidence   []Evidence     `json:"evidence,omitempty"`
}
