package company

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
)

var (
	leiPattern = regexp.MustCompile(`^[A-Za-z0-9]{18}[0-9]{2}$`)
	cikPattern = regexp.MustCompile(`^(?:CIK)?[0-9]{1,10}$`)
)

func registry(in c.Input) string {
	if v := in.String("registry"); v != "" {
		return v
	}
	if leiPattern.MatchString(in.String("query")) {
		return "gleif"
	}
	return "sec"
}
func filings(ctx context.Context, env c.Env, in c.Input) ([]c.FilingRecord, error) {
	q := strings.TrimSpace(in.String("query"))
	if registry(in) == "gleif" {
		return leiRecords(ctx, env, q, in.Limit)
	}
	return secRecords(ctx, env, q, in)
}

func leiRecords(ctx context.Context, env c.Env, q string, limit int) ([]c.FilingRecord, error) {
	base := gleif + "/api/v1/lei-records"
	type entry struct {
		ID         string
		Attributes struct {
			Entity struct {
				LegalName            struct{ Name string }
				Status, Jurisdiction string
			}
		}
	}
	var entries []entry
	if leiPattern.MatchString(q) {
		var single struct{ Data entry }
		if err := readJSON(ctx, env, "gleif", base+"/"+strings.ToUpper(q), &single); err != nil {
			return nil, err
		}
		entries = []entry{single.Data}
	} else {
		var result struct{ Data []entry }
		target := base + "?" + url.Values{"filter[entity.legalName]": {q}}.Encode()
		if err := readJSON(ctx, env, "gleif", target, &result); err != nil {
			return nil, err
		}
		entries = result.Data
	}
	var rows []c.FilingRecord
	for _, entry := range entries {
		if entry.ID == "" {
			continue
		}
		entity := entry.Attributes.Entity
		target := base + "/" + url.PathEscape(entry.ID)
		rows = append(rows, c.FilingRecord{
			Registry: "gleif", Company: entity.LegalName.Name, LEI: entry.ID, URL: target,
			Summary:  strings.TrimSpace(entity.Jurisdiction + " " + entity.Status),
			Evidence: []c.Evidence{evidence("lei", entry.ID, "gleif", target, c.MethodAPI)},
		})
		if len(rows) >= limit {
			break
		}
	}
	return rows, nil
}

func lookupCIK(ctx context.Context, env c.Env, q string) (string, error) {
	q = strings.ToUpper(strings.TrimSpace(q))
	if cikPattern.MatchString(q) {
		return fmt.Sprintf("%010s", strings.TrimPrefix(q, "CIK")), nil
	}
	var tickers map[string]struct {
		CIK           int `json:"cik_str"`
		Ticker, Title string
	}
	if err := readJSON(ctx, env, "sec-edgar", sec+"/files/company_tickers.json", &tickers); err != nil {
		return "", err
	}
	var best, score int
	for _, t := range tickers {
		rank := 0
		switch {
		case strings.EqualFold(t.Ticker, q):
			rank = 3
		case strings.EqualFold(t.Title, q):
			rank = 2
		case strings.HasPrefix(strings.ToUpper(t.Title), q+" "):
			rank = 1
		}
		if rank > score {
			score, best = rank, t.CIK
		} else if rank == score && best != t.CIK {
			best = 0
		}
	}
	if best == 0 {
		return "", c.NotFoundError("no unique SEC company match; specify a ticker or CIK")
	}
	return fmt.Sprintf("%010d", best), nil
}

func secRecords(ctx context.Context, env c.Env, q string, in c.Input) ([]c.FilingRecord, error) {
	cik, err := lookupCIK(ctx, env, q)
	if err != nil {
		return nil, err
	}
	target := secData + "/submissions/CIK" + cik + ".json"
	var data struct {
		Name    string
		Tickers []string
		Filings struct {
			Recent struct{ Form, FilingDate, ReportDate, AccessionNumber, PrimaryDocument, PrimaryDocDescription []string }
		}
	}
	var facts struct{ Facts map[string]any }
	var factsErr error
	var wg sync.WaitGroup
	if in.Bool("facts", false) {
		wg.Go(func() {
			factsErr = readJSON(ctx, env, "sec-edgar", secData+"/api/xbrl/companyfacts/CIK"+cik+".json", &facts)
		})
	}
	err = readJSON(ctx, env, "sec-edgar", target, &data)
	wg.Wait()
	if err != nil {
		return nil, err
	}
	at := func(values []string, i int) string {
		if i < len(values) {
			return values[i]
		}
		return ""
	}
	recent := data.Filings.Recent
	forms := in.List("forms")
	var rows []c.FilingRecord
	for i, form := range recent.Form {
		if len(forms) > 0 && !slices.Contains(forms, form) {
			continue
		}
		acc, doc := at(recent.AccessionNumber, i), at(recent.PrimaryDocument, i)
		link := target
		if acc != "" && doc != "" {
			n, _ := strconv.Atoi(cik)
			link = fmt.Sprintf("%s/Archives/edgar/data/%d/%s/%s", sec, n, url.PathEscape(strings.ReplaceAll(acc, "-", "")), url.PathEscape(doc))
		}
		rows = append(rows, c.FilingRecord{
			Registry: "sec", Company: data.Name, CIK: cik, Ticker: at(data.Tickers, 0),
			Form: form, FiledAt: at(recent.FilingDate, i), ReportDate: at(recent.ReportDate, i),
			Accession: acc, URL: link, Summary: at(recent.PrimaryDocDescription, i),
			Evidence: []c.Evidence{evidence("accession", acc, "sec-edgar", target, c.MethodAPI)},
		})
		if len(rows) >= in.Limit {
			break
		}
	}
	if len(rows) > 0 {
		rows[0].Facts = facts.Facts
	}
	return rows, factsErr
}
