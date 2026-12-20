package webpage

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

// CheckResponse detects explicit upstream refusals before parsing any results.
// It never retries, changes identity or follows a challenge.
func CheckResponse(r *contracts.HTTPResponse) error {
	if r == nil {
		return fmt.Errorf("empty HTTP response")
	}
	retry, _ := strconv.Atoi(r.Get("Retry-After"))
	switch {
	case r.Status == 429 || r.Status == 999:
		return &contracts.NetError{Kind: contracts.ErrRateLimited, Status: r.Status, RetryAfter: retry, Msg: fmt.Sprintf("HTTP %d", r.Status)}
	case r.Status == 401 || r.Status == 407:
		return &contracts.NetError{Kind: contracts.ErrWalled, Status: r.Status, RetryAfter: retry, Msg: fmt.Sprintf("HTTP %d", r.Status)}
	case r.Status == 404 || r.Status == 410:
		d := contracts.NotFoundError("page not found")
		d.StatusCode = r.Status
		return d
	}
	if err := CheckHTML(r); err != nil {
		return err
	}
	if r.Status == 403 || r.Status == 202 {
		return &contracts.NetError{Kind: contracts.ErrChallenge, Status: r.Status, RetryAfter: retry, Msg: fmt.Sprintf("challenge_required (HTTP %d)", r.Status)}
	}
	if r.Status < 200 || r.Status >= 300 {
		return &contracts.NetError{Kind: contracts.ErrUnreachable, Status: r.Status, RetryAfter: retry, Msg: fmt.Sprintf("HTTP %d", r.Status)}
	}
	return nil
}

// CheckHTML detects challenges and sign-in walls without imposing a status policy.
func CheckHTML(r *contracts.HTTPResponse) error {
	body := r.Body
	if r.Get("Content-Type") == "" && json.Valid(body) {
		body = nil // Inspect challenge headers, not text inside API results.
	}
	match, walled := htmlx.ClassifyHTML(r.Status, r.Header, body)
	if match.Provider == "" && !walled {
		return nil
	}
	retry, _ := strconv.Atoi(r.Get("Retry-After"))
	if match.Provider != "" {
		return &contracts.NetError{Kind: contracts.ErrChallenge, Status: r.Status, RetryAfter: retry, Msg: fmt.Sprintf("challenge_required (%s, HTTP %d)", match.Provider, r.Status)}
	}
	return &contracts.NetError{Kind: contracts.ErrWalled, Status: r.Status, RetryAfter: retry, Msg: fmt.Sprintf("HTTP %d", r.Status)}
}

func fetch(ctx context.Context, net contracts.Net, req contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r, err := net.Fetch(ctx, req)
	if err == nil {
		err = CheckResponse(r)
	}
	return r, err
}

// Read fetches exactly req. Discovered search results never use fixed-source
// rewrites: the session must authorize the URL as supplied by the index.
func Read(ctx context.Context, net contracts.Net, req contracts.HTTPRequest, in contracts.Input) (contracts.Page, error) {
	p := contracts.Page{URL: req.URL, Format: cmp.Or(in.String("as"), "markdown")}
	r, err := fetch(ctx, net, req)
	if r != nil {
		p.Status = r.Status
		p.FinalURL = cmp.Or(r.FinalURL, req.URL)
		p.ContentType = r.Get("Content-Type")
		p.Truncated = r.Truncated
	}
	if err != nil {
		if e, ok := err.(*contracts.NetError); ok && e.ExitCode() == contracts.ExitUpstreamRefused {
			if e.Kind == contracts.ErrChallenge {
				p.Blocked = contracts.BlockedChallengeRequired
			} else {
				p.Blocked = string(e.Kind)
			}
		}
		return p, err
	}
	data := r.Body
	mime, _, _ := strings.Cut(strings.ToLower(p.ContentType), ";")
	mime = strings.TrimSpace(mime)
	if req.Source == "rewrite.stack" {
		data, err = stackBody(data)
		if err != nil {
			return p, err
		}
		mime = "text/html"
	}
	if htmlx.LooksLikeFeed(mime, data) || (mime == "" || mime == "text/plain") && feedRoot(data) {
		if feed, ok := htmlx.ParseFeed(data, p.FinalURL, 200); ok {
			if err := renderFeed(&p, feed); err != nil {
				return p, err
			}
			return finalizePage(p, in)
		}
		if mime == "application/rss+xml" || mime == "application/atom+xml" || feedRoot(data) {
			return p, fmt.Errorf("malformed feed")
		}
	}
	switch {
	case mime == "text/html" || mime == "application/xhtml+xml" || mime == "" && bytes.HasPrefix(bytes.TrimSpace(data), []byte("<")):
		if err := renderHTML(&p, data, in, req.Source == "discovered"); err != nil {
			return p, err
		}
	case strings.HasPrefix(mime, "text/") || strings.Contains(mime, "json") || strings.Contains(mime, "xml") || mime == "" && utf8.Valid(data) && !bytes.ContainsRune(data, 0):
		p.Content = htmlx.CleanText(strings.ToValidUTF8(string(data), "�"))
		if p.Format == "html" {
			p.Content = "<pre>" + html.EscapeString(p.Content) + "</pre>"
		}
		if p.Format == "json" && !json.Valid(data) {
			encoded, _ := json.Marshal(p.Content)
			p.Content = string(encoded)
		}
	default:
		return p, fmt.Errorf("unsupported content type %q", mime)
	}
	return finalizePage(p, in)
}

func feedRoot(data []byte) bool {
	data = bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(data) == 0 || data[0] != '<' {
		return false
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if root, ok := tok.(xml.StartElement); ok {
			name := strings.ToLower(root.Name.Local)
			return name == "rss" || name == "rdf" || name == "feed"
		}
	}
}

func finalizePage(p contracts.Page, in contracts.Input) (contracts.Page, error) {
	if q := in.String("objective"); q != "" {
		p.Excerpt = textx.Excerpt(p.Content, q, min(1800, in.Int("max-chars", 40000)))
	}
	for range strings.FieldsSeq(p.Content) {
		p.WordCount++
	}
	if clipped := textx.Clip(p.Content, in.Int("max-chars", 40000)); len(clipped) < len(p.Content) {
		p.Truncated = true
		if p.Format == "json" {
			return p, &contracts.NetError{Kind: contracts.ErrTooLarge, Msg: "JSON exceeds --max-chars; increase the limit for a complete document"}
		}
		p.Content = clipped
	}
	return p, nil
}

func renderFeed(p *contracts.Page, feed htmlx.Feed) error {
	p.Title = feed.Title
	p.Description = feed.Description
	p.Published = feed.Published
	var baseHost string
	if u, err := url.Parse(p.FinalURL); err == nil {
		baseHost = strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
	}
	seen := map[string]bool{}
	addLink := func(raw, text string) {
		if raw == "" || seen[raw] {
			return
		}
		seen[raw] = true
		var internal bool
		if u, err := url.Parse(raw); err == nil {
			internal = baseHost != "" && strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.") == baseHost
		}
		p.Links = append(p.Links, contracts.PageLink{URL: raw, Text: text, Internal: internal})
	}
	addLink(feed.Link, feed.Title)
	for _, it := range feed.Items {
		addLink(it.Link, it.Title)
	}
	switch p.Format {
	case "text":
		p.Content = feed.Text()
	case "html":
		p.Content = feed.HTML()
	case "json":
		body, err := json.Marshal(feed)
		if err != nil {
			return err
		}
		p.Content = string(body)
	default:
		p.Content = feed.Markdown()
	}
	return nil
}

func stackBody(data []byte) ([]byte, error) {
	var response struct {
		Items []struct{ Title, Body string }
		Error string `json:"error_message"`
	}
	if json.Unmarshal(data, &response) != nil || response.Error != "" {
		return nil, fmt.Errorf("invalid Stack Exchange response")
	}
	if len(response.Items) == 0 {
		return nil, contracts.NotFoundError("question not found")
	}
	q := response.Items[0]
	return []byte("<title>" + html.EscapeString(html.UnescapeString(q.Title)) + "</title><article>" + q.Body + "</article>"), nil
}

func renderHTML(p *contracts.Page, data []byte, in contracts.Input, discovered bool) error {
	doc := htmlx.Parse(data, p.ContentType)
	if in.Bool("links", false) {
		p.Links = pageLinks(doc, p.FinalURL)
	}
	if p.Format == "json" || !discovered {
		p.JSONLD = htmlx.ExtractJSONLD(doc)
	}
	stats := htmlx.Sanitize(doc)
	p.Removed = stats.Map()
	m := htmlx.ExtractMeta(doc, p.FinalURL)
	p.Title = m.Title
	p.Description = m.Description
	p.Canonical = m.Canonical
	p.Lang = m.Lang
	p.Published = m.Published
	p.Meta = m.Other
	for k, v := range m.OpenGraph {
		p.Meta["og:"+k] = v
	}
	for k, v := range m.Twitter {
		p.Meta["twitter:"+k] = v
	}
	for k, v := range map[string]string{"author": m.Author, "robots": m.Robots, "favicon": m.Favicon, "keywords": m.Keywords, "modified": m.Modified, "image": m.Image} {
		if v != "" {
			p.Meta[k] = v
		}
	}
	root := pageBody(doc)
	text := root.Text()
	if jsShell(root, text, stats.Scripts > 0) {
		p.Blocked = "js_shell"
		return shellError(p.Status)
	}
	if section := in.String("section"); section != "" {
		root = sectionNode(root, section)
		if root == nil {
			return contracts.NotFoundError("section not found")
		}
		if p.Format == "text" || p.Format == "json" {
			text = root.Text()
		}
	}
	if selectors := in.KV("select"); len(selectors) > 0 {
		p.Selected = make(map[string][]string, len(selectors))
		for name, selector := range selectors {
			p.Selected[name] = []string{}
			remaining := in.Int("max-chars", 40000)
			for _, n := range root.Find(selector) {
				if remaining == 0 || len(p.Selected[name]) >= 1000 {
					p.Truncated = true
					break
				}
				value := n.Text()
				clipped := textx.Clip(value, remaining)
				if clipped != value {
					p.Truncated = true
				}
				p.Selected[name] = append(p.Selected[name], clipped)
				remaining -= utf8.RuneCountInString(clipped)
			}
		}
	}
	switch p.Format {
	case "text":
		p.Content = text
	case "html":
		p.Content = htmlx.HTML(root)
	case "json":
		body, err := json.Marshal(map[string]any{"title": p.Title, "text": text, "fields": p.Selected, "jsonld": p.JSONLD})
		if err != nil {
			return err
		}
		p.Content = string(body)
	default:
		p.Content = strings.TrimSpace(htmlx.ToMarkdown(root))
	}

	return nil
}

func pageBody(doc *htmlx.Node) *htmlx.Node {
	if body := doc.First("body"); body != nil {
		return body
	}
	return doc
}

func shellError(status int) error {
	return &contracts.NetError{Kind: contracts.ErrChallenge, Status: status, Msg: "js_shell: page needs JavaScript"}
}

func jsShell(root *htmlx.Node, text string, scripts bool) bool {
	if root.Type == htmlx.DocumentNode {
		text = strings.TrimSpace(strings.TrimPrefix(text, root.First("title").Text()))
	}
	text = strings.ToLower(text)
	if len(text) > 300 {
		return false
	}
	if htmlx.ContainsAny(text, "enable javascript", "javascript is required", "requires javascript") {
		return true
	}
	return (text == "" || text == "loading" || text == "loading..." || text == "loading…") && (scripts || root.First("#app,#root,#__next") != nil)
}

func sectionNode(root *htmlx.Node, name string) *htmlx.Node {
	name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "#")))
	for _, n := range root.Find("[id],h1,h2,h3,h4,h5,h6") {
		id, _ := n.Attr("id")
		heading := len(n.Tag) == 2 && n.Tag[0] == 'h' && n.Tag[1] >= '1' && n.Tag[1] <= '6'
		if !strings.EqualFold(id, name) && (!heading || !strings.Contains(strings.ToLower(n.Text()), name)) {
			continue
		}
		if !heading {
			return n
		}
		section := &htmlx.Node{}
		for _, c := range n.Parent.Children {
			if len(section.Children) == 0 && c != n {
				continue
			}
			if c != n && len(c.Tag) == 2 && c.Tag >= "h1" && c.Tag <= n.Tag {
				break
			}
			section.Children = append(section.Children, c)
		}
		return section
	}
	return nil
}

func scrape(ctx context.Context, in contracts.Input, env contracts.Env, urls []string, res *contracts.EngineResult) {
	type result struct {
		req  contracts.HTTPRequest
		page contracts.Page
		err  error
	}
	rows := make([]result, len(urls))
	parallel(len(rows), func(i int) {
		row := &rows[i]
		row.req = request(in, urls[i], true)
		row.page, row.err = Read(ctx, env.Net, row.req, in)
		row.page.URL = urls[i]
	})
	for _, row := range rows {
		if row.err != nil {
			report(res, row.req, row.err, 0)
			continue
		}
		report(res, row.req, nil, 1)
		if row.page.Truncated {
			res.Warn("page content truncated", true)
		}
		res.Add(row.page)
	}
	if res.Count == 0 {
		res.Fail(rows[0].err)
	}
}
