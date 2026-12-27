package company

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

// Display-only links; these never enter a request.
var nonEgressURIs = struct{ hn string }{"https://news.ycombinator.com/item?id="}

var slugPart = regexp.MustCompile(`[^a-z0-9-]+`)
var validSlug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)

func slug(raw string) string {
	if u := companyURL(raw); u != nil {
		return hostSlug(u.Host)
	}
	return slugPart.ReplaceAllString(strings.ToLower(raw), "")
}

func hostSlug(host string) string {
	label, _, _ := strings.Cut(strings.TrimPrefix(host, "www."), ".")
	return label // companyURL has already validated and lowercased the host
}

func careerBoards(ctx context.Context, env c.Env, u *url.URL) map[string]string {
	found := map[string]string{}
	if u == nil {
		return found
	}
	page, err := get(ctx, env, "directed", "https://"+u.Host+"/careers")
	if err != nil {
		return found
	}
	for _, l := range htmlx.ExtractLinks(htmlx.Parse(page.Body, ""), page.FinalURL) {
		parsed, err := url.Parse(l.URL)
		if err != nil || parsed.Scheme != "https" || parsed.User != nil {
			continue
		}
		host := strings.ToLower(parsed.Host)
		token, _, _ := strings.Cut(strings.Trim(parsed.Path, "/"), "/")
		var id string
		switch host {
		case "boards.greenhouse.io", "job-boards.greenhouse.io", "job-boards.eu.greenhouse.io":
			id = "greenhouse"
		case "jobs.lever.co":
			id = "lever"
		case "jobs.ashbyhq.com":
			id = "ashby"
		case "apply.workable.com":
			id = "workable"
			if token == "j" {
				continue
			}
		case "jobs.smartrecruiters.com", "careers.smartrecruiters.com":
			id = "smartrecruiters"
		default:
			if name, ok := strings.CutSuffix(host, ".recruitee.com"); ok {
				id = "recruitee"
				token = name
			}
			if strings.HasSuffix(host, ".myworkdayjobs.com") && c.ValidFixedOrigin("https://"+host) {
				found["workday"] = "https://" + host + parsed.EscapedPath()
			}
		}
		if id != "" && validSlug.MatchString(token) {
			found[id] = token
		}
	}
	return found
}

func boardURL(id, token string) string {
	switch id {
	case "greenhouse":
		return greenhouse + "/v1/boards/" + token + "/jobs"
	case "lever":
		return lever + "/v0/postings/" + token + "?mode=json"
	case "ashby":
		return ashby + "/posting-api/job-board/" + token + "?includeCompensation=true"
	case "workable":
		return workable + "/api/v1/widget/accounts/" + token
	case "smartrecruiters":
		return smart + "/v1/companies/" + token + "/postings"
	case "recruitee":
		return strings.Replace(recruitee, "*", token, 1) + "/api/offers/"
	case "workday":
		return token
	}
	return ""
}

type jobBatch struct {
	id, target string
	items      []c.Job
	err        error
}

func jobs(ctx context.Context, env c.Env, in c.Input, r *c.EngineResult) {
	raw := in.String("company")
	company := slug(raw)
	ats := cmp.Or(in.String("ats"), "auto")
	if !validSlug.MatchString(company) {
		r.Fail(c.UsageError("invalid company or board slug"))
		return
	}
	var extra []jobBatch
	for _, id := range []string{"linkedin", "hn"} {
		if !in.Bool(id, false) || len(in.Sources) > 0 && !slices.Contains(in.Sources, id) {
			continue
		}
		query := strings.TrimSpace(company + " " + in.String("query"))
		target := hn + "/api/v1/search_by_date?" + url.Values{"query": {query}, "tags": {"comment"}, "restrictSearchableAttributes": {"comment_text"}}.Encode()
		if id == "linkedin" {
			v := url.Values{"keywords": {query}}
			if l := in.String("location"); l != "" {
				v.Set("location", l)
			}
			target = linkedin + "/jobs-guest/jobs/api/seeMoreJobPostings/search?" + v.Encode()
		}
		extra = append(extra, jobBatch{id: id, target: target})
	}
	var wg sync.WaitGroup
	slots := make(chan struct{}, 5)
	runBatch := func(b *jobBatch) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			resp, err := get(ctx, env, b.id, b.target)
			if err != nil {
				b.err = err
				return
			}
			b.items, b.err = parseJobs(b.id, b.target, resp.Body)
		})
	}
	// Start optional linkedin/hn fetches concurrently with /careers detection.
	for i := range extra {
		runBatch(&extra[i])
	}
	found := map[string]string{}
	if ats == "auto" || ats == "workday" {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		found = careerBoards(cctx, env, companyURL(raw))
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			r.Warn("careers page detection timed out; board links may be missing", true)
		}
		cancel()
	}
	var atsBatches []jobBatch
	for _, b := range boards {
		if !in.UseSource(b) || ats != "auto" && ats != b.ID {
			continue
		}
		token := found[b.ID]
		if token == "" {
			if len(found) > 0 || b.ID == "workday" || b.ID == "recruitee" && ats == "auto" {
				continue
			}
			token = company
			if ats != "auto" && validSlug.MatchString(raw) {
				token = raw
			}
		}
		atsBatches = append(atsBatches, jobBatch{id: b.ID, target: boardURL(b.ID, token)})
	}
	if len(atsBatches)+len(extra) == 0 {
		wg.Wait()
		r.Fail(c.NotFoundError("no matching public careers board link"))
		return
	}
	for i := range atsBatches {
		runBatch(&atsBatches[i])
	}
	wg.Wait()
	batches := append(atsBatches, extra...)
	seen := map[string]bool{}
	var failed error
	ok := false
	contains := func(s, q string) bool { return strings.Contains(strings.ToLower(s), strings.ToLower(q)) }
	for _, b := range batches {
		status := c.NewSourceStatus(b.id, len(b.items), b.err)
		if b.err != nil {
			if ats == "auto" && b.id != "linkedin" && b.id != "hn" && c.ErrorFrom(b.err).Code == c.CodeNotFound {
				status.Status = c.SourceSkipped
			} else {
				if status.Status == c.SourceBlocked || failed == nil {
					failed = b.err
				}
				r.Warn(b.id+": "+status.Reason, true)
			}
		} else {
			ok = true
		}
		r.Source(status)
		for _, j := range b.items {
			location := j.Location + " " + j.Workplace
			if j.Source == "hn" {
				location = j.Description
			}
			if !contains(j.Title+" "+j.Description, in.String("query")) || !contains(location, in.String("location")) {
				continue
			}
			if j.Source == "linkedin" && !contains(slug(j.Company), company) {
				continue
			}
			key := cmp.Or(j.URL, j.Source+":"+j.ID)
			if seen[key] || r.Count >= in.Limit {
				continue
			}
			seen[key] = true
			r.Add(j)
		}
	}
	if !ok && failed != nil {
		r.Fail(failed)
	}
}

type posting map[string]any

func value(m posting, path string) any {
	var v any = map[string]any(m)
	for k := range strings.SplitSeq(path, ".") {
		obj, _ := v.(map[string]any)
		v = obj[k]
	}
	return v
}
func str(m posting, paths ...string) string {
	for _, path := range paths {
		switch v := value(m, path).(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}
func list(m posting, path string) []posting {
	items, _ := value(m, path).([]any)
	var out []posting
	for _, item := range items {
		if v, ok := item.(map[string]any); ok {
			out = append(out, v)
		}
	}
	return out
}
func number(m posting, path string) float64 { v, _ := value(m, path).(float64); return v }

var employmentSep = strings.NewReplacer(" ", "", "-", "")
var employmentTypes = map[string]string{"fulltime": "full", "parttime": "part", "internship": "intern", "temporary": "temp"}

func parseJobs(id, target string, body []byte) ([]c.Job, error) {
	var items []posting
	var board string
	switch id {
	case "linkedin", "workday":
		doc := htmlx.Parse(body, "")
		if id == "linkedin" {
			for _, card := range doc.Find(".base-card,.job-search-card") {
				href, _ := card.First("a").Attr("href")
				date, _ := card.First("time").Attr("datetime")
				items = append(items, posting{"title": card.First("h3").Text(), "company": card.First("h4").Text(), "location": card.First(".job-search-card__location").Text(), "url": href, "date": date})
			}
		} else {
			for _, ld := range htmlx.ExtractJSONLD(doc) {
				if ld["@type"] == "JobPosting" {
					items = append(items, ld)
				}
			}
			if len(items) == 0 {
				return nil, fmt.Errorf("Workday did not publish GET-accessible JobPosting data")
			}
		}
	case "lever":
		if err := json.Unmarshal(body, &items); err != nil {
			return nil, err
		}
	default:
		var data posting
		if err := json.Unmarshal(body, &data); err != nil {
			return nil, err
		}
		key := cmp.Or(map[string]string{"hn": "hits", "recruitee": "offers", "smartrecruiters": "content"}[id], "jobs")
		if _, ok := data[key].([]any); !ok {
			return nil, fmt.Errorf("missing %s array", key)
		}
		items = list(data, key)
		if id == "ashby" {
			board = str(data, "companyName", "company.name", "company", "jobBoardName")
			if u, err := url.Parse(target); board == "" && err == nil {
				board = u.Path[strings.LastIndexByte(u.Path, '/')+1:]
			}
		}
	}
	method := cmp.Or(map[string]string{"linkedin": c.MethodHTML, "workday": c.MethodJSONLD}[id], c.MethodAPI)
	var out []c.Job
	for _, p := range items {
		j := c.Job{
			Source: id, Confidence: .95,
			ID:          str(p, "id", "shortcode", "objectID", "uuid"),
			Title:       str(p, "title", "text", "name"),
			Company:     cmp.Or(str(p, "company", "company.name", "companyName", "company_name", "hiringOrganization.name"), board),
			Location:    str(p, "location", "location.name", "location.fullLocation", "location.city", "categories.location", "city", "jobLocation.address.addressLocality"),
			Department:  str(p, "department", "department.label", "categories.team"),
			Workplace:   strings.ToLower(str(p, "workplaceType", "workplace_type")),
			Employment:  str(p, "employmentType", "employment_type", "categories.commitment", "typeOfEmployment.label"),
			PostedAt:    str(p, "publishedAt", "first_published", "updated_at", "releasedDate", "created_at", "date", "datePosted", "published_on"),
			URL:         str(p, "absolute_url", "hostedUrl", "jobUrl", "url", "careers_url", "shortlink", "ref"),
			ApplyURL:    str(p, "applyUrl", "application_url"),
			Description: str(p, "descriptionPlain", "descriptionPlainText", "description", "content", "comment_text"),
		}
		if j.URL == "" && id == "workable" && j.ID != "" {
			j.URL = workable + "/j/" + url.PathEscape(j.ID) + "/"
		}
		if j.URL == "" && id == "workday" {
			j.URL = target
		}
		j.ID = cmp.Or(j.ID, j.URL)
		if t := number(p, "createdAt"); t > 0 {
			j.PostedAt = time.UnixMilli(int64(t)).UTC().Format(time.RFC3339)
		}
		if j.Department == "" {
			if deps := list(p, "departments"); len(deps) > 0 {
				j.Department = str(deps[0], "name")
			}
		}
		kind := strings.ToLower(employmentSep.Replace(j.Employment))
		j.Employment = cmp.Or(employmentTypes[kind], j.Employment)
		if p["isRemote"] == true || p["remote"] == true {
			j.Workplace = "remote"
		}
		if strings.ContainsAny(j.Description, "<&") {
			j.Description = htmlx.Parse([]byte(html.UnescapeString(j.Description)), "").Text()
		}
		if id == "hn" {
			if !strings.Contains(strings.ToLower(str(p, "story_title")), "who is hiring?") {
				continue
			}
			j.URL = nonEgressURIs.hn + j.ID
			j.Title, _, _ = strings.Cut(j.Description, "|")
			j.Title = strings.TrimSpace(j.Title)
			j.Confidence = .7
		}
		if j.Title == "" || j.URL == "" {
			continue
		}
		salary(p, &j)
		j.Evidence = []c.Evidence{evidence("title", j.Title, id, target, method), evidence("url", j.URL, id, target, method)}
		for _, field := range []struct{ k, v string }{{"id", j.ID}, {"location", j.Location}, {"company", j.Company}, {"workplace", j.Workplace}, {"department", j.Department}, {"employment", j.Employment}, {"posted_at", j.PostedAt}, {"apply_url", j.ApplyURL}, {"currency", j.Currency}, {"salary_unit", j.SalaryUnit}} {
			if field.v != "" {
				j.Evidence = append(j.Evidence, evidence(field.k, field.v, id, target, method))
			}
		}
		if j.SalaryMax > 0 {
			j.Evidence = append(j.Evidence, evidence("salary_max", fmt.Sprint(j.SalaryMax), id, target, method))
		}
		if j.SalaryMin > 0 {
			j.Evidence = append(j.Evidence, evidence("salary_min", fmt.Sprint(j.SalaryMin), id, target, method))
		}
		out = append(out, j)
	}
	return out, nil
}

// Ashby publishes mixed salary, bonus and equity components. Prefer
// structured amounts. Some postings only have a formatted range.
func ashbySalary(p posting, j *c.Job) {
	components := list(p, "compensation.summaryComponents")
	if summary, ok := value(p, "compensation.compensationTierSummary").(map[string]any); ok {
		components = append(components, summary)
	}
	for _, tier := range list(p, "compensation.compensationTiers") {
		components = append(components, list(tier, "components")...)
	}
	for _, v := range components {
		switch strings.ToLower(str(v, "compensationType", "type")) {
		case "salary", "base salary", "basesalary", "":
		default:
			continue
		}
		lo := cmp.Or(number(v, "minValue"), number(v, "min"))
		hi := cmp.Or(number(v, "maxValue"), number(v, "max"))
		if lo == 0 && hi == 0 {
			continue
		}
		j.SalaryMin, j.SalaryMax = lo, hi
		j.Currency = str(v, "currencyCode", "currency")
		j.SalaryUnit = str(v, "interval", "period")
		return
	}
	summary := str(p, "compensation.scrapeableCompensationSalarySummary", "compensation.compensationTierSummary")
	m := ashbyRange.FindStringSubmatch(summary)
	if m == nil {
		return
	}
	currency := func(s string) string {
		return cmp.Or(map[string]string{"$": "USD", "€": "EUR", "£": "GBP", "CA$": "CAD", "A$": "AUD"}[s], strings.ToUpper(s))
	}
	if m[3] != "" && currency(m[1]) != currency(m[3]) {
		return
	}
	amount := func(raw string) float64 {
		s := strings.ToUpper(strings.ReplaceAll(raw, ",", ""))
		s, k := strings.CutSuffix(s, "K")
		n, err := strconv.ParseFloat(s, 64)
		if err != nil || n > 1e12 {
			return 0
		}
		if k {
			n *= 1000
		}
		return n
	}
	lo, hi := amount(m[2]), amount(m[4])
	if lo == 0 || hi < lo {
		return
	}
	j.SalaryMin, j.SalaryMax = lo, hi
	j.Currency = currency(m[1])
	j.SalaryUnit = cmp.Or(map[string]string{"hr": "hour", "mo": "month", "yr": "year"}[strings.ToLower(m[5])], m[5])
}

const ashbyMoney = `(CA\$|A\$|[$€£]|USD|EUR|GBP|CAD|AUD)`
const ashbyAmount = `([0-9][0-9,]*(?:\.[0-9]+)?[kK]?)`

var ashbyRange = regexp.MustCompile(`(?i)` + ashbyMoney + `\s*` + ashbyAmount + `\s*(?:[-–—]|to)\s*` + ashbyMoney + `?\s*` + ashbyAmount + `(?:\s*(?:/|per\s+)?(hourly|hour|hr|monthly|month|mo|yearly|year|yr|annual))?`)

func salary(p posting, j *c.Job) {
	if ranges := list(p, "pay_input_ranges"); len(ranges) > 0 {
		v := ranges[0]
		j.SalaryMin = number(v, "min_cents") / 100
		j.SalaryMax = number(v, "max_cents") / 100
		j.Currency = str(v, "currency_type", "currency")
		j.SalaryUnit = str(v, "interval", "period")
	} else {
		j.SalaryMin = number(p, "salaryRange.min")
		j.SalaryMax = number(p, "salaryRange.max")
		j.Currency = str(p, "salaryRange.currency")
		j.SalaryUnit = str(p, "salaryRange.interval")
		if j.Source == "ashby" {
			ashbySalary(p, j)
		}
	}
	switch strings.ToLower(j.SalaryUnit) {
	case "yearly", "annual", "per-year", "1 year", "year":
		j.SalaryUnit = "year"
	case "hourly", "per-hour", "hour", "1 hour":
		j.SalaryUnit = "hour"
	case "monthly", "per-month", "month", "1 month":
		j.SalaryUnit = "month"
	}
}
