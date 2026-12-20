package webpage

import (
	"cmp"
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

func pageLinks(doc *htmlx.Node, base string) []contracts.PageLink {
	var out []contracts.PageLink
	for _, l := range htmlx.ExtractLinks(doc, base) {
		out = append(out, contracts.PageLink{URL: l.URL, Text: l.Text, Rel: l.Rel, Internal: l.Internal})
	}
	return out
}
func linkDocument(r *contracts.HTTPResponse, err error) (*htmlx.Node, error) {
	if err != nil {
		return nil, err
	}
	doc := htmlx.Parse(r.Body, r.Get("Content-Type"))
	root := pageBody(doc)
	if jsShell(root, root.Text(), doc.First("script") != nil) {
		return nil, shellError(r.Status)
	}
	return doc, nil
}

func links(ctx context.Context, in contracts.Input, env contracts.Env, raw string, res *contracts.EngineResult) {
	req := request(in, raw, false)
	r, err := fetch(ctx, env.Net, req)
	doc, err := linkDocument(r, err)
	if err != nil {
		report(res, req, err, 0)
		res.Fail(err)
		return
	}
	var items []contracts.PageLink
	limit := in.Limit
	if limit <= 0 {
		limit = 100
	}
	base := cmp.Or(r.FinalURL, raw)
	for _, l := range pageLinks(doc, base) {
		if l.Internal && in.Bool("external", false) || !l.Internal && in.Bool("internal", false) {
			continue
		}
		items = append(items, l)
		if len(items) >= limit {
			break
		}
	}
	if in.Bool("check", false) {
		seed, _ := url.Parse(raw)
		errs := make([]error, len(items))
		parallel(len(items), func(i int) {
			item := &items[i]
			dest, parseErr := url.Parse(item.URL)
			if parseErr != nil || !textx.SameSite(dest.Hostname(), seed.Hostname()) {
				errs[i] = fmt.Errorf("outside same-site scope")
				return
			}
			reply, err := env.Net.Fetch(ctx, contracts.HTTPRequest{Source: "directed", Method: "HEAD", URL: item.URL})
			if reply != nil {
				item.Status = reply.Status
			}
			errs[i] = err
		})
		failed := 0
		var reason string
		for _, err := range errs {
			if err != nil {
				failed++
				if reason == "" {
					reason = strings.TrimSpace(err.Error())
				}
			}
		}
		if failed > 0 {
			res.Warn(fmt.Sprintf("%d link checks incomplete: %s", failed, reason), true)
		}
	}
	for _, item := range items {
		res.Add(item)
	}
	report(res, req, nil, len(items))
}
