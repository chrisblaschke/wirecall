package websearch

import (
	"cmp"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

func direct(engine string, q contracts.SearchQuery) contracts.HTTPRequest {
	v := url.Values{"q": {q.Query}}
	var endpoint string
	switch engine {
	case "bing":
		endpoint = bing + "/search"
		v.Set("format", "rss")
		if q.Region != "" {
			country, _, _ := strings.Cut(q.Region, "-")
			v.Set("cc", country)
		}
		if filter := map[string]string{"day": "ez1", "week": "ez2", "month": "ez3", "year": "ez5"}[q.TimeRange]; filter != "" {
			v.Set("filters", `ex1:"`+filter+`"`)
		}
	case "ddg":
		endpoint = ddg + "/html/"
		if q.Region != "" {
			v.Set("kl", q.Region)
		}
		if q.TimeRange != "" {
			v.Set("df", q.TimeRange[:1])
		}
	case "wikipedia":
		endpoint = wiki + "/w/api.php"
		v = url.Values{"action": {"query"}, "list": {"search"}, "format": {"json"}, "srsearch": {q.Query}, "srlimit": {strconv.Itoa(min(50, q.Limit))}}
	case "news":
		endpoint = news + "/rss/search"
		if d := map[string]string{"day": "1d", "week": "7d", "month": "30d", "year": "365d"}[q.TimeRange]; d != "" {
			v.Set("q", q.Query+" when:"+d)
		}
	}
	return contracts.HTTPRequest{Source: "index." + engine, Method: "GET", URL: endpoint + "?" + v.Encode()}
}

func (s *Searcher) local(q contracts.SearchQuery) contracts.HTTPRequest {
	r := contracts.HTTPRequest{Source: "local", Method: "GET", Header: map[string]string{"Accept": "application/json"}}
	if s.Kind == "ax0s" {
		r.Method = "POST"
		r.URL = s.BaseURL + "/v1/search"
		r.Header["Content-Type"] = "application/json"
		body := map[string]any{"queries": []string{q.Query}, "max_results": min(20, q.Limit)}
		if q.TimeRange != "" {
			body["time_range"] = q.TimeRange
		}
		if q.Region != "" {
			body["region"] = q.Region
		}
		r.Body, _ = json.Marshal(body)
	} else {
		v := url.Values{"q": {q.Query}, "format": {"json"}}
		if q.TimeRange != "" {
			v.Set("time_range", q.TimeRange)
		}
		if q.Region != "" {
			v.Set("language", q.Region)
		}
		r.URL = s.BaseURL + "/search?" + v.Encode()
	}
	return r
}

func cleanHTML(s string) string {
	doc := htmlx.Parse([]byte(s), "utf-8")
	htmlx.Sanitize(doc)
	return doc.Text()
}

func parse(engine string, r *contracts.HTTPResponse) ([]contracts.SearchHit, string, error) {
	var warning string
	var hits []contracts.SearchHit
	add := func(h contracts.SearchHit) {
		h.URL = textx.Unwrap(h.URL)
		if textx.CanonicalURL(h.URL) == "" || len(hits) >= 200 {
			return
		}
		h.Rank = len(hits) + 1
		h.Engine = engine
		hits = append(hits, h)
	}
	switch engine {
	case "bing", "news":
		var feed struct {
			XMLName xml.Name `xml:"rss"`
			Items   []struct {
				Title       string `xml:"title"`
				Link        string `xml:"link"`
				Description string `xml:"description"`
				Date        string `xml:"pubDate"`
			} `xml:"channel>item"`
		}
		if xml.Unmarshal(r.Body, &feed) != nil {
			return nil, "", fmt.Errorf("invalid RSS feed")
		}
		for _, row := range feed.Items {
			add(contracts.SearchHit{Title: cleanHTML(row.Title), URL: strings.TrimSpace(row.Link), Snippet: cleanHTML(row.Description), Published: row.Date})
		}
	case "ddg":
		doc := htmlx.Parse(r.Body, r.Get("Content-Type"))
		htmlx.Sanitize(doc)
		for _, a := range doc.Find("a.result__a,a.result-link") {
			href, _ := a.Attr("href")
			if strings.HasPrefix(href, "//") {
				href = "https:" + href
			}
			var snippet string
			for p := a.Parent; p != nil && p != doc; p = p.Parent {
				cls, _ := p.Attr("class")
				if strings.Contains(" "+cls+" ", " result ") || strings.Contains(cls, "result__body") {
					snippet = p.First(".result__snippet,.result-snippet").Text()
					break
				}
			}
			add(contracts.SearchHit{Title: a.Text(), URL: href, Snippet: snippet})
		}
		if len(hits) == 0 && doc.First(".no-results,.no-results__message,.results--no-result") == nil && !strings.Contains(strings.ToLower(doc.Text()), "no results") {
			return nil, "", fmt.Errorf("unrecognized search response")
		}
	case "wikipedia":
		var data struct {
			Query struct {
				Search []struct{ Title, Snippet string }
			}
		}
		if json.Unmarshal(r.Body, &data) != nil || data.Query.Search == nil {
			return nil, "", fmt.Errorf("invalid Wikipedia API response")
		}
		for _, row := range data.Query.Search {
			add(contracts.SearchHit{Title: row.Title, URL: wiki + "/wiki/" + url.PathEscape(strings.ReplaceAll(row.Title, " ", "_")), Snippet: cleanHTML(row.Snippet)})
		}
	case "local":
		type result struct {
			Title, URL, Content, Snippet, PublishedDate string
			Published                                   string `json:"published_at"`
			Engines                                     []string
		}
		type batch struct {
			Outcome string
			Results []result
		}
		var data struct {
			batch
			Queries []batch
		}
		if json.Unmarshal(r.Body, &data) != nil {
			return nil, "", fmt.Errorf("invalid local search response")
		}
		rows := data.batch
		if len(data.Queries) > 0 {
			rows = data.Queries[0]
		}
		if rows.Outcome == "failed" || rows.Results == nil {
			return nil, "", fmt.Errorf("local search failed or returned no results array")
		}
		if rows.Outcome == "degraded" || data.Outcome == "degraded" {
			warning = "search degraded"
		}
		for _, row := range rows.Results {
			add(contracts.SearchHit{Title: cleanHTML(row.Title), URL: row.URL, Snippet: cleanHTML(cmp.Or(row.Snippet, row.Content)), Published: cmp.Or(row.Published, row.PublishedDate), Engines: row.Engines})
		}
	}
	return hits, warning, nil
}
