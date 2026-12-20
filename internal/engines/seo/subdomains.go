package seo

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

const subdomainSourceTimeout = 15 * time.Second

func subdomainInputs(in c.Input) (string, []c.SourceSpec, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in.String("domain"))), ".")
	host = strings.TrimPrefix(host, "*.")
	if !c.ValidFixedOrigin("https://"+host) || strings.HasPrefix(host, "*.") {
		return "", nil, c.UsageError("expected a domain")
	}
	if textx.IsPublicSuffix(strings.TrimPrefix(host, "www.")) {
		return "", nil, c.UsageError("expected a domain, not a public or shared suffix")
	}
	var active []c.SourceSpec
	for _, src := range subdomainSources {
		if in.UseSource(src) {
			active = append(active, src)
		}
	}
	if len(active) == 0 {
		return "", nil, c.UsageError("no enabled subdomain sources")
	}
	return host, active, nil
}

// Each source observation contributes one date to both range endpoints.
type subdomainObs struct{ name, seen string }

func subdomains(ctx context.Context, env c.Env, in c.Input, r *c.EngineResult) {
	domain, active, err := subdomainInputs(in)
	if err != nil {
		r.Fail(err)
		return
	}
	type sourceOut struct {
		rows []subdomainObs
		ms   int64
		err  error
	}
	results := make([]sourceOut, len(active))
	c.Parallel(len(active), len(active), func(i int) {
		start := time.Now()
		sctx, cancel := context.WithTimeout(ctx, subdomainSourceTimeout)
		defer cancel()
		out := &results[i]
		switch active[i].ID {
		case "crtsh":
			out.rows, out.err = fetchCrtSh(sctx, env.Net, domain)
		case "certspotter":
			out.rows, out.err = fetchCertSpotter(sctx, env.Net, domain)
		case "wayback":
			out.rows, out.err = fetchWaybackSubdomains(sctx, env.Net, domain)
		}
		out.ms = time.Since(start).Milliseconds()
	})

	merged := map[string]*c.SubdomainRecord{}
	var firstErr error
	success := false
	for i, res := range results {
		src := active[i]
		status := c.NewSourceStatus(src.ID, len(res.rows), res.err)
		status.Origin, status.Ms = src.Origins[0], res.ms
		r.Source(status)
		if res.err != nil {
			r.Warn(src.ID+": "+status.Reason, true)
			firstErr = cmp.Or(firstErr, res.err)
			continue
		}
		success = true
		for _, obs := range res.rows {
			name := normalizeSubdomain(obs.name, domain)
			if name == "" {
				continue
			}
			rec := merged[name]
			if rec == nil {
				rec = &c.SubdomainRecord{Name: name}
				merged[name] = rec
			}
			if !slices.Contains(rec.Sources, src.ID) {
				rec.Sources = append(rec.Sources, src.ID)
			}
			if obs.seen != "" && (rec.FirstSeen == "" || obs.seen < rec.FirstSeen) {
				rec.FirstSeen = obs.seen
			}
			rec.LastSeen = max(rec.LastSeen, obs.seen)
		}
	}

	if !success {
		r.Fail(firstErr)
		return
	}

	names := slices.Sorted(maps.Keys(merged))
	limit := in.Limit
	if limit <= 0 {
		limit = 100
	}
	records := make([]c.SubdomainRecord, min(limit, len(names)))
	for i := range records {
		rec := merged[names[i]]
		slices.Sort(rec.Sources)
		records[i] = *rec
	}
	if in.Bool("resolve", false) && len(records) > 0 {
		resolveSubdomains(ctx, env.Net, records, r)
	}

	for _, rec := range records {
		r.Add(rec)
	}
}

func resolveSubdomains(ctx context.Context, net c.Net, records []c.SubdomainRecord, r *c.EngineResult) {
	families := [...]string{"A", "AAAA"}
	errs := make([][2]error, len(records))
	c.Parallel(len(records), 6, func(i int) {
		rec := &records[i]
		for j, qtype := range families {
			ans, err := net.Resolve(ctx, c.DNSQuery{Name: rec.Name, Type: qtype})
			errs[i][j] = err
			for _, ip := range ans.Records {
				if !slices.Contains(rec.IPs, ip) {
					rec.IPs = append(rec.IPs, ip)
				}
			}
		}
	})
	for i, pair := range errs {
		resolved := len(records[i].IPs) > 0
		if resolved || pair[0] == nil && pair[1] == nil {
			records[i].Resolves = &resolved
		}
		for j, err := range pair {
			if err != nil {
				r.Warn(fmt.Sprintf("resolve %s %s: %v", records[i].Name, families[j], err), true)
			}
		}
	}
}

func normalizeSubdomain(raw, domain string) string {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimSuffix(host, ".")
	for strings.HasPrefix(host, "*.") {
		host = strings.TrimPrefix(host, "*.")
	}
	if !c.ValidFixedOrigin("https://" + host) {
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
	if len(raw) >= 8 && strings.Trim(raw[:8], "0123456789") == "" {
		return raw[:4] + "-" + raw[4:6] + "-" + raw[6:8]
	}
	return ""
}

func fetchCrtSh(ctx context.Context, net c.Net, domain string) ([]subdomainObs, error) {
	u := crtshOrigin + "/?" + url.Values{"q": {"%." + domain}, "output": {"json"}}.Encode()
	var entries []struct {
		CommonName     string `json:"common_name"`
		NameValue      string `json:"name_value"`
		NotBefore      string `json:"not_before"`
		EntryTimestamp string `json:"entry_timestamp"`
	}
	if err := readSource(ctx, net, "crtsh", u, &entries); err != nil {
		return nil, err
	}
	var out []subdomainObs
	for _, e := range entries {
		seen := cmp.Or(datePrefix(e.NotBefore), datePrefix(e.EntryTimestamp))
		if e.CommonName != "" {
			out = append(out, subdomainObs{e.CommonName, seen})
		}
		for line := range strings.SplitSeq(e.NameValue, "\n") {
			if line != "" {
				out = append(out, subdomainObs{line, seen})
			}
		}
	}
	return out, nil
}

func fetchCertSpotter(ctx context.Context, net c.Net, domain string) ([]subdomainObs, error) {
	v := url.Values{"domain": {domain}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
	u := certspotterOrigin + "/v1/issuances?" + v.Encode()
	var entries []struct {
		DNSNames  []string `json:"dns_names"`
		NotBefore string   `json:"not_before"`
	}
	if err := readSource(ctx, net, "certspotter", u, &entries); err != nil {
		return nil, err
	}
	var out []subdomainObs
	for _, e := range entries {
		seen := datePrefix(e.NotBefore)
		for _, name := range e.DNSNames {
			out = append(out, subdomainObs{name, seen})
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
	var rows [][]string
	if err := readSource(ctx, net, "wayback", u, &rows); err != nil {
		return nil, err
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
		out = append(out, subdomainObs{parsed.Hostname(), seen})
	}
	return out, nil
}

func readSource(ctx context.Context, net c.Net, source, target string, dst any) error {
	resp, err := net.Fetch(ctx, c.HTTPRequest{Source: source, Method: "GET", URL: target, Header: map[string]string{"Accept": "application/json"}})
	if err != nil {
		return err
	}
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
	if source == "crtsh" && len(bytes.TrimSpace(resp.Body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(resp.Body, dst); err != nil {
		return fmt.Errorf("%s invalid JSON: %w", source, err)
	}
	return nil
}
