package social

import (
	"cmp"
	"context"
	"encoding/xml"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
)

func newsPosts(ctx context.Context, env c.Env, in c.Input, targets []c.PlannedAction, r *c.EngineResult) ([]c.SocialPost, error) {
	type batch struct {
		posts []c.SocialPost
		err   error
	}
	results := make([]batch, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() { results[i].posts, results[i].err = readNews(ctx, env, in, t.Source) })
	}
	wg.Wait()
	var failed error
	successes := 0
	for i, b := range results {
		status := c.SourceStatus{ID: targets[i].Source, Status: c.SourceOK, Items: len(b.posts)}
		if b.err != nil {
			failed = b.err
			status.Status = c.SourceFailed
			status.Reason = b.err.Error()
			r.Warn(status.ID+": "+status.Reason, true)
		} else {
			successes++
			if len(b.posts) == 0 {
				status.Status = c.SourceEmpty
			}
		}
		r.Source(status)
	}
	if successes == 0 {
		return nil, failed
	}
	var merged []c.SocialPost
	urls, titles := map[string]bool{}, map[string]bool{}
	for len(merged) < in.Limit {
		before := len(merged)
		for i := range results {
			b := &results[i]
			for len(b.posts) > 0 {
				post := b.posts[0]
				b.posts = b.posts[1:]
				title := strings.ToLower(strings.Join(strings.Fields(post.Title), " "))
				u, _, _ := strings.Cut(post.URL, "#")
				if u == "" || urls[u] || title != "" && titles[title] {
					continue
				}
				urls[u], titles[title] = true, true
				merged = append(merged, post)
				break
			}
		}
		if len(merged) == before {
			break
		}
	}
	return merged, nil
}

func readNews(ctx context.Context, env c.Env, in c.Input, id string) ([]c.SocialPost, error) {
	q := in.String("query")
	hours := max(1, int((in.Duration("since", 24*time.Hour)+time.Hour-1)/time.Hour))
	window := strconv.Itoa(hours) + "h"
	var out []c.SocialPost
	if id == "gnews" {
		lang, country := cmp.Or(in.String("lang"), "en"), cmp.Or(in.String("country"), "US")
		target := gnews + "/rss/search?" + url.Values{"q": {q + " when:" + window}, "hl": {lang + "-" + country}, "gl": {country}, "ceid": {country + ":" + lang}}.Encode()
		data, err := fetch(ctx, env, id, target)
		if err != nil {
			return nil, err
		}
		var feed struct {
			XMLName xml.Name `xml:"rss"`
			Items   []struct {
				Title  string `xml:"title"`
				Link   string `xml:"link"`
				Date   string `xml:"pubDate"`
				Source string `xml:"source"`
			} `xml:"channel>item"`
		}
		if err := xml.Unmarshal(data, &feed); err != nil {
			return nil, err
		}
		for _, item := range feed.Items {
			title := strings.TrimSuffix(item.Title, " - "+item.Source)
			out = append(out, c.SocialPost{Platform: "news", Title: title, URL: item.Link, Channel: item.Source, PublishedAt: item.Date, Evidence: []c.Evidence{{Field: "url", Source: id, Method: c.MethodAPI, URL: target}}})
		}
		return out, nil
	}
	target := gdelt + "/api/v2/doc/doc?" + url.Values{"query": {q}, "mode": {"artlist"}, "format": {"json"}, "timespan": {window}, "maxrecords": {strconv.Itoa(in.Limit)}}.Encode()
	var data struct {
		Articles []struct{ URL, Title, Domain, SeenDate string }
	}
	if err := readJSON(ctx, env, id, target, &data); err != nil {
		return nil, fmt.Errorf("GDELT: %w", err)
	}
	for _, item := range data.Articles {
		out = append(out, c.SocialPost{Platform: "news", Title: item.Title, URL: item.URL, Channel: item.Domain, PublishedAt: item.SeenDate, Evidence: []c.Evidence{{Field: "url", Source: id, Method: c.MethodAPI, URL: target}}})
	}
	return out, nil
}
