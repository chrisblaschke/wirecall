package websearch

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

// Searcher is stateless. A configured backend replaces public queries,
// including when the local service fails.
type Searcher struct {
	Net           contracts.Net
	Kind, BaseURL string
}

func (s *Searcher) Search(ctx context.Context, q contracts.SearchQuery) ([]contracts.SearchHit, error) {
	// An empty successful index still counts as a successful search.
	hits, _, err := s.search(ctx, q)
	return hits, err
}

func (s *Searcher) SearchDetailed(ctx context.Context, q contracts.SearchQuery) (contracts.SearchReport, error) {
	hits, rows, err := s.search(ctx, q)
	rep := contracts.SearchReport{Hits: hits}
	for _, row := range rows {
		rep.Sources = append(rep.Sources, row.status)
		if row.status.Reason != "" {
			rep.Warnings = append(rep.Warnings, row.status.ID+": "+row.status.Reason)
		}
	}
	return rep, err
}

type sourceResult struct {
	hits   []contracts.SearchHit
	status contracts.SourceStatus
	err    error
}

func (s *Searcher) query(ctx context.Context, engine string, q contracts.SearchQuery, filterQuery string) sourceResult {
	start := time.Now()
	req := direct(engine, q)
	if engine == "local" {
		req = s.local(q)
	}
	u, _ := url.Parse(req.URL)
	status := contracts.SourceStatus{ID: req.Source, Status: contracts.SourceOK}
	if u != nil {
		status.Origin = u.Scheme + "://" + u.Host
	}
	r, err := s.Net.Fetch(ctx, req)
	if err == nil {
		err = webpage.CheckResponse(r)
	}
	var hits []contracts.SearchHit
	if err == nil {
		hits, status.Reason, err = parse(engine, r)
		if err == nil {
			hits = filter(hits, filterQuery)
		}
	}
	status.Ms = time.Since(start).Milliseconds()
	status.Items = len(hits)
	if err != nil {
		status.Status = contracts.SourceFailed
		if code := contracts.ErrorFrom(err).ExitCode; code == contracts.ExitUpstreamRefused || code == contracts.ExitPolicy {
			status.Status = contracts.SourceBlocked
		}
		status.Reason = err.Error()
	} else if len(hits) == 0 {
		status.Status = contracts.SourceEmpty
	}
	return sourceResult{hits, status, err}
}

func (s *Searcher) search(ctx context.Context, q contracts.SearchQuery) ([]contracts.SearchHit, []sourceResult, error) {
	if s == nil || s.Net == nil {
		return nil, nil, contracts.ConfigError("web transport is unavailable", "configure the network session")
	}
	q.Query = strings.TrimSpace(q.Query)
	if q.Query == "" {
		return nil, nil, contracts.UsageError("missing search query")
	}
	if q.Limit <= 0 {
		q.Limit = 10
	}
	if q.Site != "" {
		q.Query = "site:" + q.Site + " " + q.Query
	}
	if s.BaseURL != "" {
		q.Engines = []string{"local"}
	}
	engines, err := choose(q)
	if err != nil {
		return nil, nil, err
	}
	if engines[0] == "local" && s.BaseURL == "" {
		return nil, nil, contracts.ConfigError("no local search backend", "configure WIRECALL_SEARCH_URL")
	}
	rows := make([]sourceResult, len(engines))
	var wg sync.WaitGroup
	for i, engine := range engines {
		wg.Go(func() { rows[i] = s.query(ctx, engine, q, q.Query) })
	}
	wg.Wait()
	// RSS can silently ignore site:. If DDG challenged the request and
	// Bing is already selected, try one keyword search on Bing. Always
	// apply the original host and path constraints to its results.
	b, d := slices.Index(engines, "bing"), slices.Index(engines, "ddg")
	var challenge *contracts.NetError
	if b >= 0 && d >= 0 && rows[b].status.Status == contracts.SourceEmpty &&
		errors.As(rows[d].err, &challenge) && challenge.Kind == contracts.ErrChallenge {
		if keywords := siteKeywords(q.Query); keywords != "" {
			retry := q
			retry.Query = keywords
			row := s.query(ctx, "bing", retry, q.Query)
			row.status.Ms += rows[b].status.Ms
			rows[b] = row
		}
	}
	var lists [][]contracts.SearchHit
	var first error
	for _, row := range rows {
		if row.err != nil {
			if first == nil || contracts.ErrorFrom(row.err).ExitCode == contracts.ExitUpstreamRefused {
				first = row.err
			}
			continue
		}
		lists = append(lists, row.hits)
	}
	if len(lists) == 0 {
		return nil, rows, first
	}
	hits := textx.Fuse(q.Query, lists...)
	return hits[:min(len(hits), q.Limit)], rows, nil
}

func choose(q contracts.SearchQuery) ([]string, error) {
	engines := q.Engines
	if len(engines) == 0 {
		engines = []string{"bing", "ddg", "wikipedia"}
	}
	var out []string
	for _, engine := range engines {
		e := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(engine)), "index.")
		switch e {
		case "bing", "ddg", "news", "local":
		case "wikipedia":
			if len(engines) > 1 && (q.Site != "" || len(sites(q.Query)) > 0 || q.TimeRange != "") {
				continue
			}
		default:
			return nil, contracts.UsageError(fmt.Sprintf("unknown search engine %q", engine))
		}
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	if len(out) == 0 || len(out) > 1 && slices.Contains(out, "local") {
		return nil, contracts.UsageError("choose public engines or local")
	}
	return out, nil
}

func siteKeywords(query string) string {
	domains := sites(query)
	if len(domains) != 1 {
		return ""
	}
	var terms []string
	for term := range strings.FieldsSeq(query) {
		if len(sites(term)) == 0 {
			terms = append(terms, term)
		}
	}
	if len(terms) == 0 {
		return ""
	}
	host, _, _ := strings.Cut(domains[0], "/")
	label, _, _ := strings.Cut(strings.TrimPrefix(host, "www."), ".")
	return strings.Join(append(terms, label), " ")
}

func sites(query string) []string {
	var out []string
	for w := range strings.FieldsSeq(strings.ToLower(query)) {
		if site, ok := strings.CutPrefix(strings.Trim(w, "()"), "site:"); ok && site != "" {
			out = append(out, strings.TrimPrefix(strings.TrimPrefix(site, "https://"), "http://"))
		}
	}
	return out
}

// Some RSS feeds silently ignore site: and return unrelated results.
// Require the requested host/path, not a substring in the title or snippet.
func filter(hits []contracts.SearchHit, query string) []contracts.SearchHit {
	domains := sites(query)
	return slices.DeleteFunc(hits, func(h contracts.SearchHit) bool {
		if len(domains) == 0 {
			return false
		}
		u, err := url.Parse(h.URL)
		if err != nil {
			return true
		}
		for _, site := range domains {
			host, path, _ := strings.Cut(site, "/")
			prefix := "/" + strings.TrimSuffix(path, "/")
			actual := strings.ToLower(u.Path)
			if textx.SameSite(u.Hostname(), host) && (path == "" || actual == prefix || strings.HasPrefix(actual, prefix+"/")) {
				return false
			}
		}
		return true
	})
}
