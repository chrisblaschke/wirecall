package seo

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

const subdomainSourceTimeout = 15 * time.Second

func subdomainHost(in c.Input) (string, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in.String("domain"))), ".")
	host = strings.TrimPrefix(host, "*.")
	if !c.ValidFixedOrigin("https://"+host) || strings.HasPrefix(host, "*.") {
		return "", c.UsageError("expected a domain")
	}
	if textx.IsPublicSuffix(strings.TrimPrefix(host, "www.")) {
		return "", c.UsageError("expected a domain, not a public or shared suffix")
	}
	return host, nil
}

type subdomainObs struct {
	name      string
	firstSeen string
	lastSeen  string
}

func subdomains(ctx context.Context, env c.Env, in c.Input, r *c.EngineResult) {
	domain, err := subdomainHost(in)
	if err != nil {
		r.Fail(err)
		return
	}
	var active []c.SourceSpec
	for _, src := range subdomainSources {
		if in.UseSource(src) {
			active = append(active, src)
		}
	}
	if len(active) == 0 {
		r.Fail(c.UsageError("no enabled subdomain sources"))
		return
	}

	type sourceOut struct {
		src  c.SourceSpec
		rows []subdomainObs
		ms   int64
		err  error
	}
	results := make([]sourceOut, len(active))
	var wg sync.WaitGroup
	for i, src := range active {
		wg.Go(func() {
			start := time.Now()
			sctx, cancel := context.WithTimeout(ctx, subdomainSourceTimeout)
			defer cancel()
			var rows []subdomainObs
			var fetchErr error
			switch src.ID {
			case "crtsh":
				rows, fetchErr = fetchCrtSh(sctx, env.Net, domain)
			case "certspotter":
				rows, fetchErr = fetchCertSpotter(sctx, env.Net, domain)
			case "wayback":
				rows, fetchErr = fetchWaybackSubdomains(sctx, env.Net, domain)
			}
			results[i] = sourceOut{src: src, rows: rows, ms: time.Since(start).Milliseconds(), err: fetchErr}
		})
	}
	wg.Wait()

	merged := map[string]*c.SubdomainRecord{}
	var firstErr error
	var okSources int
	for _, res := range results {
		status := c.SourceStatus{
			ID:     res.src.ID,
			Origin: res.src.Origins[0],
			Status: c.SourceOK,
			Items:  len(res.rows),
			Ms:     res.ms,
		}
		if res.err != nil {
			status.Status = c.SourceFailed
			if d := c.ErrorFrom(res.err); d.ExitCode == c.ExitUpstreamRefused || d.ExitCode == c.ExitPolicy {
				status.Status = c.SourceBlocked
			}
			status.Reason = res.err.Error()
			r.Warn(res.src.ID+": "+res.err.Error(), true)
			if firstErr == nil {
				firstErr = res.err
			}
			r.Source(status)
			continue
		}
		okSources++
		if len(res.rows) == 0 {
			status.Status = c.SourceEmpty
		}
		r.Source(status)
		for _, obs := range res.rows {
			name := normalizeSubdomain(obs.name, domain)
			if name == "" {
				continue
			}
			rec, exists := merged[name]
			if !exists {
				rec = &c.SubdomainRecord{Name: name}
				merged[name] = rec
			}
			if !slices.Contains(rec.Sources, res.src.ID) {
				rec.Sources = append(rec.Sources, res.src.ID)
			}
			if obs.firstSeen != "" && (rec.FirstSeen == "" || obs.firstSeen < rec.FirstSeen) {
				rec.FirstSeen = obs.firstSeen
			}
			if obs.lastSeen != "" && (rec.LastSeen == "" || obs.lastSeen > rec.LastSeen) {
				rec.LastSeen = obs.lastSeen
			}
		}
	}

	if okSources == 0 && firstErr != nil {
		r.Fail(firstErr)
		return
	}

	records := make([]c.SubdomainRecord, 0, len(merged))
	for _, rec := range merged {
		slices.Sort(rec.Sources)
		records = append(records, *rec)
	}
	slices.SortFunc(records, func(a, b c.SubdomainRecord) int {
		return strings.Compare(a.Name, b.Name)
	})
	limit := in.Limit
	if limit <= 0 {
		limit = 100
	}
	if len(records) > limit {
		records = records[:limit]
	}

	if in.Bool("resolve", false) && len(records) > 0 {
		resolveSubdomains(ctx, env.Net, records, r)
	}

	for _, rec := range records {
		r.Add(rec)
	}
}

func resolveSubdomains(ctx context.Context, net c.Net, records []c.SubdomainRecord, r *c.EngineResult) {
	errs := make([]error, len(records))
	slots := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i := range records {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			var ips []string
			var lastErr error
			var anyAnswered bool
			for _, qtype := range []string{"A", "AAAA"} {
				ans, err := net.Resolve(ctx, c.DNSQuery{Name: records[i].Name, Type: qtype})
				if err != nil {
					lastErr = err
					continue
				}
				anyAnswered = true
				for _, ip := range ans.Records {
					if !slices.Contains(ips, ip) {
						ips = append(ips, ip)
					}
				}
			}
			if !anyAnswered && lastErr != nil {
				errs[i] = lastErr
				return
			}
			resolved := len(ips) > 0
			records[i].Resolves = &resolved
			records[i].IPs = ips
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			r.Warn(fmt.Sprintf("resolve %s: %v", records[i].Name, err), true)
		}
	}
}

func normalizeSubdomain(raw, domain string) string {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimSuffix(host, ".")
	for strings.HasPrefix(host, "*.") {
		host = strings.TrimPrefix(host, "*.")
	}
	if host == "" || !c.ValidFixedOrigin("https://"+host) || strings.HasPrefix(host, "*.") {
		return ""
	}
	if host != domain && !strings.HasSuffix(host, "."+domain) {
		return ""
	}
	return host
}

func datePrefix(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 10 && raw[4] == '-' && raw[7] == '-' {
		return raw[:10]
	}
	if len(raw) >= 8 {
		allDigits := true
		for i := range 8 {
			if raw[i] < '0' || raw[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return raw[0:4] + "-" + raw[4:6] + "-" + raw[6:8]
		}
	}
	return ""
}

func fetchCrtSh(ctx context.Context, net c.Net, domain string) ([]subdomainObs, error) {
	u := crtshOrigin + "/?" + url.Values{"q": {"%." + domain}, "output": {"json"}}.Encode()
	resp, err := net.Fetch(ctx, c.HTTPRequest{Source: "crtsh", Method: "GET", URL: u, Header: map[string]string{"Accept": "application/json"}})
	if err != nil {
		return nil, err
	}
	if err := checkCTStatus("crtsh", resp); err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(resp.Body))) == 0 {
		return nil, nil
	}
	var entries []struct {
		CommonName     string `json:"common_name"`
		NameValue      string `json:"name_value"`
		NotBefore      string `json:"not_before"`
		EntryTimestamp string `json:"entry_timestamp"`
	}
	if err := json.Unmarshal(resp.Body, &entries); err != nil {
		return nil, fmt.Errorf("crtsh invalid JSON: %w", err)
	}
	var out []subdomainObs
	for _, e := range entries {
		seen := datePrefix(e.NotBefore)
		if seen == "" {
			seen = datePrefix(e.EntryTimestamp)
		}
		if e.CommonName != "" {
			out = append(out, subdomainObs{name: e.CommonName, firstSeen: seen, lastSeen: seen})
		}
		for line := range strings.SplitSeq(e.NameValue, "\n") {
			if line != "" {
				out = append(out, subdomainObs{name: line, firstSeen: seen, lastSeen: seen})
			}
		}
	}
	return out, nil
}

func fetchCertSpotter(ctx context.Context, net c.Net, domain string) ([]subdomainObs, error) {
	v := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
	u := certspotterOrigin + "/v1/issuances?" + v.Encode()
	resp, err := net.Fetch(ctx, c.HTTPRequest{Source: "certspotter", Method: "GET", URL: u, Header: map[string]string{"Accept": "application/json"}})
	if err != nil {
		return nil, err
	}
	if err := checkCTStatus("certspotter", resp); err != nil {
		return nil, err
	}
	var entries []struct {
		DNSNames  []string `json:"dns_names"`
		NotBefore string   `json:"not_before"`
	}
	if err := json.Unmarshal(resp.Body, &entries); err != nil {
		return nil, fmt.Errorf("certspotter invalid JSON: %w", err)
	}
	var out []subdomainObs
	for _, e := range entries {
		seen := datePrefix(e.NotBefore)
		for _, name := range e.DNSNames {
			out = append(out, subdomainObs{name: name, firstSeen: seen, lastSeen: seen})
		}
	}
	return out, nil
}

func fetchWaybackSubdomains(ctx context.Context, net c.Net, domain string) ([]subdomainObs, error) {
	v := url.Values{
		"url":      {"*." + domain + "/*"},
		"output":   {"json"},
		"fl":       {"original,timestamp"},
		"collapse": {"urlkey"},
		"limit":    {"500"},
	}
	u := waybackOrigin + "/cdx/search/cdx?" + v.Encode()
	resp, err := net.Fetch(ctx, c.HTTPRequest{Source: "wayback", Method: "GET", URL: u, Header: map[string]string{"Accept": "application/json"}})
	if err != nil {
		return nil, err
	}
	if err := checkCTStatus("wayback", resp); err != nil {
		return nil, err
	}
	var rows [][]string
	if err := json.Unmarshal(resp.Body, &rows); err != nil {
		return nil, fmt.Errorf("wayback invalid JSON: %w", err)
	}
	if len(rows) <= 1 {
		return nil, nil
	}
	var out []subdomainObs
	for _, row := range rows[1:] {
		if len(row) == 0 {
			continue
		}
		raw := strings.TrimSpace(row[0])
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		var seen string
		if len(row) > 1 {
			seen = datePrefix(row[1])
		}
		out = append(out, subdomainObs{name: parsed.Hostname(), firstSeen: seen, lastSeen: seen})
	}
	return out, nil
}

func checkCTStatus(source string, resp *c.HTTPResponse) error {
	if resp == nil {
		return fmt.Errorf("%s empty response", source)
	}
	if resp.Status == 429 {
		return &c.NetError{Kind: c.ErrRateLimited, Status: 429, Msg: source + " HTTP 429"}
	}
	if resp.Status == 403 {
		return &c.NetError{Kind: c.ErrChallenge, Status: 403, Msg: source + " HTTP 403"}
	}
	if resp.Status != 200 {
		return fmt.Errorf("%s HTTP %d", source, resp.Status)
	}
	return nil
}
