package output

import (
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/search"
)

// RenderEngineResult keeps item streams distinct from metadata. Never send
// diagnostics to stdout in a machine-readable stream.
func (f *Formatter) RenderEngineResult(w io.Writer, r c.EngineResult) error {
	switch f.Format {
	case FormatJSON, FormatCompact, FormatJSONL:
		if len(f.Fields) > 0 {
			r.Items = ProjectFields(r.Items, f.Fields).([]any)
		}
		if f.Format != FormatJSONL {
			return f.writeJSON(w, r)
		}
		if err := writeLines(w, r.Items); err != nil {
			return err
		}
		r.Items = nil
		return WriteJSON(f.Stderr, struct {
			Kind string `json:"kind"`
			c.EngineResult
		}{"summary", r}, false)
	case FormatCSV:
		rows, keys := records(r.Items, f.Fields, false)
		out := csv.NewWriter(w)
		if len(keys) > 0 {
			if err := out.Write(csvRow(slices.Clone(keys))); err != nil {
				return err
			}
		}
		for _, row := range rows {
			cells := make([]string, len(keys))
			for i, k := range keys {
				cells[i] = scalar(row[k])
			}
			if err := out.Write(csvRow(cells)); err != nil {
				return err
			}
		}
		out.Flush()
		if err := out.Error(); err != nil {
			return err
		}
		w = f.Stderr
	default:
		ew := &errWriter{w: w}
		name := r.Command
		if f.Format == FormatMD {
			name = "## " + name
		}
		ew.printf("%s · %d results\n", f.bold(name), r.Count)
		if f.Format == FormatMD && len(f.Fields) == 0 && r.Command == "web scrape" {
			for _, x := range r.Items {
				m, _ := normalize(x).(map[string]any)
				if content, ok := m["content"].(string); ok && content != "" {
					ew.println("\n### ", Safe(firstNonEmpty(scalar(m["title"]), scalar(m["url"]))), "\n\n", Safe(scalar(m["url"])), "\n\n", Safe(content), "\n")
				} else {
					f.table(ew, []any{x})
				}
			}
		} else {
			f.table(ew, r.Items)
		}
		if ew.err != nil {
			return ew.err
		}
	}
	ew := &errWriter{w: w}
	if r.Partial {
		ew.println(f.paint(sgrYellow, "Partial coverage"))
	}
	for _, s := range r.Sources {
		ew.println(f.dim("Source: "), Safe(oneLine(strings.Join([]string{s.ID, s.Origin, s.Status, s.Reason}, " "))))
	}
	for _, v := range r.Warnings {
		ew.println(f.paint(sgrYellow, "Warning: "), Safe(oneLine(v)))
	}
	if r.Error != nil {
		ew.println(f.paint(sgrRed, "Error: "), Safe(oneLine(r.Error.Message+" "+r.Error.NextAction)))
	}
	return ew.err
}

// csvRow takes ownership of cells. CSV quoting alone doesn't prevent a
// spreadsheet from evaluating formulas, including ones in column names.
func csvRow(cells []string) []string {
	for i, cell := range cells {
		if cell != "" && strings.IndexByte("=+-@\t\r", cell[0]) >= 0 {
			cells[i] = "'" + cell
		}
	}
	return cells
}

func scalar(x any) string {
	if x == nil {
		return ""
	}
	if s, ok := x.(string); ok {
		return s
	}
	return compactJSON(x)
}

// Pick the fields people compare. CSV always retains the full record.
func displayFields(x any) string {
	switch x.(type) {
	case search.Result, *search.Result:
		return "operation.id operation.summary"
	case c.ProviderSpec, *c.ProviderSpec:
		return "id name category"
	case c.OperationSpec, *c.OperationSpec:
		return "id summary method origin path params examples.cli privacy.data_sent"
	case c.Person, *c.Person:
		return "name title headline company location linkedin_url confidence"
	case c.Company, *c.Company:
		return "name domain industry size headquarters founded description open_jobs linkedin_url"
	case c.Job, *c.Job:
		return "title company location workplace posted_at source url"
	case c.Page, *c.Page:
		return "status title word_count description excerpt content url"
	case c.SearchHit, *c.SearchHit:
		return "rank title snippet engine url"
	case c.EmailCheck, *c.EmailCheck:
		return "email verdict reason mail_provider catch_all smtp_code confidence"
	case c.EmailCandidate, *c.EmailCandidate:
		return "email status published pattern check.verdict check.reason confidence"
	case c.SocialPost, *c.SocialPost:
		return "platform title text author published_at url"
	case c.SEOReport, *c.SEOReport:
		return "url status score counts findings.message"
	case c.DNSReport, *c.DNSReport:
		return "domain a aaaa mx.host mail_provider spf dmarc not_checked"
	case c.SubdomainRecord, *c.SubdomainRecord:
		return "name sources last_seen resolves ips"
	case c.HeaderReport, *c.HeaderReport:
		return "url status server tls.version missing"
	case c.FilingRecord, *c.FilingRecord:
		return "registry company form filed_at ticker cik lei url"
	case c.TechSignal, *c.TechSignal:
		return "name category version confidence"
	}
	return ""
}

func records(items []any, fields []string, human bool) ([]map[string]any, []string) {
	keys := splitFields(fields)
	if human && len(keys) == 0 && len(items) > 0 {
		keys = strings.Fields(displayFields(items[0]))
	}
	rows := make([]map[string]any, 0, len(items))
	seen := map[string]bool{}
	for _, x := range items {
		obj := normalize(x)
		row, ok := ProjectTableFields(obj, keys).(map[string]any)
		if !ok {
			row = map[string]any{"value": obj}
		}
		if human && len(fields) == 0 && len(keys) > 0 {
			if ev, ok := lookup(obj, []string{"evidence", "source"}); ok {
				var sources []string
				sourcesList, _ := ev.([]any)
				for _, s := range sourcesList {
					if id := scalar(s); id != "" && !slices.Contains(sources, id) {
						sources = append(sources, id)
					}
				}
				if len(sources) > 0 {
					row["via"] = strings.Join(sources, ", ")
				}
			}
		}
		for k := range row {
			seen[k] = true
		}
		rows = append(rows, row)
	}
	if len(keys) == 0 {
		keys = sortedKeys(seen)
	} else if human && len(fields) == 0 {
		keys = slices.DeleteFunc(keys, func(k string) bool { return !seen[k] })
		if seen["via"] {
			keys = append(keys, "via")
		}
	}
	return rows, keys
}

func (f *Formatter) table(ew *errWriter, items []any) {
	rows, keys := records(items, f.Fields, true)
	if len(rows) == 0 || len(keys) == 0 {
		return
	}
	vals := make([][]string, 0, len(rows)+1)
	vals = append(vals, slices.Clone(keys))
	widths := make([]int, len(keys))
	for _, r := range rows {
		cells := make([]string, len(keys))
		for i, k := range keys {
			cells[i] = scalar(r[k])
		}
		vals = append(vals, cells)
	}
	for _, row := range vals {
		for i, v := range row {
			row[i] = oneLine(Safe(v))
			widths[i] = max(widths[i], textWidth(row[i]))
		}
	}
	total := 0
	for _, n := range widths {
		total += n + 2
	}
	if total > f.Width && f.Format == FormatTable {
		// A vertical table preserves links on narrow screens.
		for _, row := range vals[1:] {
			ew.println()
			for i, v := range row {
				if v != "" {
					ew.println(f.dim(pad(vals[0][i], 17)), "  ", truncate(v, 500))
				}
			}
		}
		return
	}
	for n, row := range vals {
		if f.Format == FormatMD {
			if n == 0 {
				ew.println()
			}
			for i, v := range row {
				row[i] = strings.ReplaceAll(v, "|", "\\|")
			}
			ew.println("| ", strings.Join(row, " | "), " |")
			if n == 0 {
				ew.println("|", strings.Repeat(" --- |", len(keys)))
			}
			continue
		}
		for i, v := range row {
			if i < len(row)-1 {
				row[i] = pad(v, widths[i])
			}
		}
		line := strings.Join(row, "  ")
		if n == 0 {
			line = f.dim(line)
		}
		ew.println(line)
	}
	if f.Format == FormatMD {
		ew.println()
	}
}

func (f *Formatter) RenderEnginePlan(w io.Writer, p c.EnginePlan) error {
	p.NetworkRequestsMade = 0
	if f.Format == FormatCSV {
		rows := [][]string{{"command", "kind", "class", "source", "method", "qtype", "target", "sends", "note", "notes", "max_requests", "network_requests_made"}}
		targets := p.Targets
		if len(targets) == 0 {
			targets = []c.PlannedAction{{}}
		}
		for _, a := range targets {
			rows = append(rows, csvRow([]string{p.Command, a.Kind, a.Class, a.Source, a.Method, a.QType, a.Target, strings.Join(a.Sends, "; "), a.Note, strings.Join(p.Notes, "; "), fmt.Sprint(p.MaxRequests), "0"}))
		}
		return csv.NewWriter(w).WriteAll(rows)
	}
	if f.Format != FormatTable && f.Format != FormatMD {
		return f.writeJSON(w, p)
	}
	ew := &errWriter{w: w}
	title, prefix := p.Command, ""
	if f.Format == FormatMD {
		title = "## " + title
		prefix = "- "
	}
	ew.printf("%s · dry run · max requests: %d\n", f.bold(title), p.MaxRequests)
	for _, a := range p.Targets {
		ew.println(prefix, Safe(oneLine(strings.Join([]string{a.Kind, a.Method, a.QType, a.Class, a.Source, a.Target}, " "))))
		if len(a.Sends) > 0 {
			ew.println("  Sends: ", Safe(strings.Join(a.Sends, ", ")))
		}
		if a.Note != "" {
			ew.println("  ", Safe(a.Note))
		}
	}
	for _, v := range p.Notes {
		ew.println(Safe(v))
	}
	if f.Format == FormatMD {
		ew.println()
	}
	ew.println("Network requests made: 0")
	return ew.err
}

func (f *Formatter) RenderSources(w io.Writer, engines []c.Engine) error {
	specs := make([]c.EngineSpec, 0, len(engines))
	for _, e := range engines {
		specs = append(specs, e.Spec())
	}
	if f.Format == FormatJSONL {
		return writeLines(w, specs)
	}
	if f.Format == FormatCSV {
		rows := [][]string{{"command", "source", "origins", "sends", "default", "index", "note", "directed"}}
		for _, s := range specs {
			sources := s.Sources
			if len(sources) == 0 {
				sources = []c.SourceSpec{{}}
			}
			for _, src := range sources {
				rows = append(rows, csvRow([]string{s.Name(), src.ID, strings.Join(src.Origins, "; "), strings.Join(src.Sends, "; "), fmt.Sprint(src.Default), fmt.Sprint(src.Index), src.Note, compactJSON(s.Directed)}))
			}
		}
		return csv.NewWriter(w).WriteAll(rows)
	}
	if f.Format != FormatTable && f.Format != FormatMD {
		return f.writeJSON(w, specs)
	}
	ew := &errWriter{w: w}
	for _, s := range specs {
		if f.Format == FormatMD {
			ew.println("### ", s.Name())
		} else {
			ew.println(f.bold(s.Name()))
		}
		if s.MaxRequests == 0 {
			ew.println("  Offline")
		}
		for _, src := range s.Sources {
			label := src.ID
			if !src.Default {
				label += " (optional)"
			}
			ew.println("  ", label, ": ", strings.Join(src.Origins, ", "))
			ew.println("    Sends: ", strings.Join(src.Sends, ", "))
			if src.Note != "" {
				ew.println("    ", src.Note)
			}
		}
		d := s.Directed
		if d.Scope != "" {
			ew.printf("  User targets (%s): requested host and path/query\n", d.Scope)
		}
		if d.DNS {
			ew.println("  DNS resolver: requested names and record types")
		}
		if d.SMTP {
			ew.println("  MX servers: recipient addresses (SMTP envelope only)")
		}
		if d.MaxDiscovered > 0 {
			ew.printf("  Discovered links: host and path/query for up to %d results\n", d.MaxDiscovered)
		}
	}
	return ew.err
}

func (f *Formatter) RenderOrigins(w io.Writer, origins []string) error {
	origins = slices.Clone(origins)
	slices.Sort(origins)
	origins = slices.Compact(origins)
	if f.Format == FormatJSONL {
		return writeLines(w, origins)
	}
	if f.Format == FormatCSV {
		out := csv.NewWriter(w)
		if err := out.Write([]string{"origin"}); err != nil {
			return err
		}
		for _, o := range origins {
			if err := out.Write(csvRow([]string{o})); err != nil {
				return err
			}
		}
		out.Flush()
		return out.Error()
	}
	if f.Format != FormatTable && f.Format != FormatMD {
		return f.writeJSON(w, origins)
	}
	for _, o := range origins {
		if f.Format == FormatMD {
			o = "- " + o
		}
		if _, err := fmt.Fprintln(w, o); err != nil {
			return err
		}
	}
	return nil
}
