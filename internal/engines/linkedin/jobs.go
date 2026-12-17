package linkedin

import (
	"cmp"
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

const guest = origin + "/jobs-guest/jobs/api/"

var digits = regexp.MustCompile(`^[0-9]+$`)

func jobID(raw string) string {
	if strings.HasPrefix(raw, "linkedin.com/") || strings.HasPrefix(raw, "www.linkedin.com/") {
		raw = "https://" + raw
	}
	if link := linkedURL(raw); link != nil {
		if !strings.HasPrefix(link.Path, "/jobs/view/") {
			return ""
		}
		raw = strings.TrimSuffix(strings.TrimPrefix(link.Path, "/jobs/view/"), "/")
		if strings.Contains(raw, "/") {
			return ""
		}
		raw = raw[strings.LastIndex(raw, "-")+1:]
	}
	if !digits.MatchString(raw) {
		return ""
	}
	return raw
}
func jobParams(in c.Input) (url.Values, error) {
	keywords := cmp.Or(in.String("keywords"), in.String("query"))
	q := url.Values{}
	if location := in.String("location"); location != "" {
		q.Set("location", location)
	}
	if company := in.String("company"); company != "" {
		if digits.MatchString(company) {
			q.Set("f_C", company)
		} else {
			keywords += " " + company
		}
	}
	q.Set("keywords", keywords)
	var modes []string
	for i, mode := range []string{"onsite", "remote", "hybrid"} {
		if in.Bool(mode, false) {
			modes = append(modes, strconv.Itoa(i+1))
		}
	}
	if len(modes) > 0 {
		q.Set("f_WT", strings.Join(modes, ","))
	}
	for _, filter := range []struct {
		key, param string
		codes      map[string]string
	}{
		{"posted", "f_TPR", map[string]string{"24h": "r86400", "week": "r604800", "month": "r2592000"}},
		{"level", "f_E", map[string]string{"intern": "1", "internship": "1", "entry": "2", "entry-level": "2", "associate": "3", "mid": "4", "senior": "4", "mid-senior": "4", "director": "5", "executive": "6"}},
		{"type", "f_JT", map[string]string{"full": "F", "full-time": "F", "part": "P", "part-time": "P", "contract": "C", "temp": "T", "temporary": "T", "volunteer": "V", "intern": "I", "internship": "I"}},
	} {
		v := strings.ToLower(in.String(filter.key))
		if v == "" {
			continue
		}
		code := filter.codes[v]
		if code == "" {
			return nil, c.UsageError("unsupported --" + filter.key + " filter")
		}
		q.Set(filter.param, code)
	}
	return q, nil
}

func cleanLink(link string) string {
	if strings.HasPrefix(link, "/") && !strings.HasPrefix(link, "//") {
		link = origin + link
	}
	u := linkedURL(link)
	if u == nil {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
func cards(doc *htmlx.Node, u string) []c.Job {
	var jobsFound []c.Job
	for _, node := range doc.Find("[data-entity-urn]") {
		urn := attr(node, "data-entity-urn")
		link := cleanLink(attr(node.First("a.base-card__full-link"), "href"))
		id := cmp.Or(jobID(strings.TrimPrefix(urn, "urn:li:jobPosting:")), jobID(link))
		title := node.First("h3.base-search-card__title").Text()
		if id == "" || title == "" {
			continue
		}
		j := c.Job{
			ID:         id,
			Title:      title,
			Company:    node.First("h4.base-search-card__subtitle").Text(),
			Location:   node.First(".job-search-card__location").Text(),
			PostedAt:   attr(node.First("time[datetime]"), "datetime"),
			URL:        cmp.Or(link, origin+"/jobs/view/"+id),
			CompanyURL: cleanLink(attr(node.First("a.hidden-nested-link"), "href")),
			Source:     "linkedin",
			Confidence: .9,
		}
		j.Evidence = Evidence(j, jobs.ID, u, c.MethodHTML)
		jobsFound = append(jobsFound, j)
	}
	return jobsFound
}
func listJobs(ctx context.Context, in c.Input, net c.Net, r *c.EngineResult) {
	q, err := jobParams(in)
	if err != nil {
		r.Fail(err)
		return
	}
	seen := map[string]bool{}
	hydrate := in.Bool("hydrate", false)
	stop := false
	for start := 0; !stop && r.Count < in.Limit; start += 25 {
		q.Set("start", strconv.Itoa(start))
		u := guest + "seeMoreJobPostings/search?" + q.Encode()
		doc, err := fetch(ctx, net, jobs.ID, u)
		if err != nil {
			r.Warn(err.Error(), true)
			if r.Count == 0 {
				r.Fail(err)
			}
			return
		}
		before := r.Count
		var batch []c.Job
		for _, j := range cards(doc, u) {
			if seen[j.ID] {
				continue
			}
			seen[j.ID] = true
			batch = append(batch, j)
			if before+len(batch) >= in.Limit {
				break
			}
		}
		if hydrate && len(batch) > 0 {
			type hydrated struct {
				job c.Job
				err error
			}
			res := make([]hydrated, len(batch))
			var stopped atomic.Bool
			var wg sync.WaitGroup
			slots := make(chan struct{}, 4)
			for i, j := range batch {
				wg.Go(func() {
					slots <- struct{}{}
					defer func() { <-slots }()
					if stopped.Load() || ctx.Err() != nil {
						return
					}
					full, err := detail(ctx, net, j.ID)
					res[i] = hydrated{job: full, err: err}
					if err != nil {
						if d := c.ErrorFrom(err); d.ExitCode == c.ExitUpstreamRefused || d.ExitCode == c.ExitPolicy {
							stopped.Store(true)
						}
					}
				})
			}
			wg.Wait()
			if stopped.Load() {
				// Keep the remaining cards already received but make no more requests.
				hydrate, stop = false, true
			}
			for i := range batch {
				if res[i].err != nil {
					r.Warn(res[i].err.Error(), true)
					continue
				}
				if res[i].job.ID != "" {
					j := batch[i]
					full := res[i].job
					full.Company = cmp.Or(full.Company, j.Company)
					full.CompanyURL = cmp.Or(full.CompanyURL, j.CompanyURL)
					full.Title = cmp.Or(full.Title, j.Title)
					full.Location = cmp.Or(full.Location, j.Location)
					full.PostedAt = cmp.Or(full.PostedAt, j.PostedAt)
					full.URL = j.URL
					full.Evidence = append(full.Evidence, j.Evidence...)
					batch[i] = full
				}
			}
		}
		for _, j := range batch {
			r.Add(j)
			if r.Count >= in.Limit {
				return
			}
		}
		if before == r.Count {
			return
		}
	}
}

var amount = regexp.MustCompile(`[0-9][0-9,]*(?:\.[0-9]+)?`)

func salary(j *c.Job, s string) {
	switch {
	case strings.Contains(s, "CAD") || strings.Contains(s, "CA$"):
		j.Currency = "CAD"
	case strings.Contains(s, "AUD") || strings.Contains(s, "A$"):
		j.Currency = "AUD"
	case strings.Contains(s, "$") || strings.Contains(s, "USD"):
		j.Currency = "USD"
	case strings.Contains(s, "€"):
		j.Currency = "EUR"
	case strings.Contains(s, "£"):
		j.Currency = "GBP"
	}
	vals := amount.FindAllString(s, 2)
	if len(vals) > 0 {
		j.SalaryMin, _ = strconv.ParseFloat(strings.ReplaceAll(vals[0], ",", ""), 64)
	}
	if len(vals) > 1 {
		j.SalaryMax, _ = strconv.ParseFloat(strings.ReplaceAll(vals[1], ",", ""), 64)
	}
	s = strings.ToLower(s)
	for _, unit := range []string{"year", "month", "hour"} {
		if strings.Contains(s, unit) || strings.Contains(s, "/"+map[string]string{"year": "yr", "month": "mo", "hour": "hr"}[unit]) {
			j.SalaryUnit = unit
			break
		}
	}
}

func detail(ctx context.Context, net c.Net, id string) (c.Job, error) {
	u := guest + "jobPosting/" + id
	doc, err := fetch(ctx, net, jobs.ID, u)
	if err != nil {
		return c.Job{}, err
	}
	j := c.Job{
		ID:          id,
		Source:      "linkedin",
		Confidence:  .95,
		URL:         origin + "/jobs/view/" + id,
		Title:       doc.First(".top-card-layout__title,.topcard__title,h1").Text(),
		Company:     doc.First(".topcard__org-name-link,.topcard__flavor a").Text(),
		CompanyURL:  cleanLink(attr(doc.First(".topcard__org-name-link,.topcard__flavor a"), "href")),
		Location:    doc.First(".topcard__flavor--bullet,.job-search-card__location").Text(),
		Description: cmp.Or(doc.First(".show-more-less-html__markup").Text(), doc.First(".description__text").Text()),
		PostedAt:    attr(doc.First("time[datetime]"), "datetime"),
	}
	for _, li := range doc.Find(".description__job-criteria-item,.description__job-criteria-list li") {
		label := strings.ToLower(li.First("h3,.description__job-criteria-subheader").Text())
		v := li.First("span,.description__job-criteria-text").Text()
		switch label {
		case "seniority level":
			j.Level = v
		case "employment type":
			j.Employment = cmp.Or(map[string]string{"full-time": "full", "part-time": "part", "contract": "contract", "temporary": "temp", "internship": "intern", "volunteer": "volunteer"}[strings.ToLower(v)], v)
		case "job function":
			j.Department = v
		case "industries", "industry":
			j.Industries = v
		}
	}
	salary(&j, doc.First(".compensation__salary,.salary,.job-details-jobs-unified-top-card__salary").Text())
	apply := attr(doc.First("a.apply-button,a.topcard__apply-button,a[data-tracking-control-name*=apply]"), "href")
	if link := linkedURL(apply); link != nil {
		apply = cmp.Or(link.Query().Get("url"), apply)
	}
	if parsed, err := url.Parse(apply); err == nil && parsed.Host != "" && (parsed.Scheme == "https" || parsed.Scheme == "http") {
		j.ApplyURL = apply
	}
	if j.Title == "" && j.Description == "" {
		return c.Job{}, c.NotFoundError("no public job details found")
	}
	j.Evidence = Evidence(j, jobs.ID, u, c.MethodHTML)
	return j, nil
}
