package social

import (
	"cmp"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

var ytID = regexp.MustCompile(`^@?[a-zA-Z0-9_.-]{1,100}$`)

func youtubeInput(in c.Input) (string, string, error) {
	mode, val := "", ""
	for _, key := range []string{"query", "channel", "video"} {
		if v := strings.TrimSpace(in.String(key)); v != "" {
			if mode != "" {
				return "", "", c.UsageError("choose one YouTube query, --channel or --video")
			}
			mode, val = key, v
		}
	}
	if mode == "query" {
		return mode, val, nil
	}
	if strings.Contains(val, "/") {
		u, err := url.Parse(val)
		if err != nil {
			return "", "", c.UsageError("invalid YouTube URL")
		}
		host := strings.ToLower(u.Hostname())
		path := strings.Split(strings.Trim(u.Path, "/"), "/")
		val = ""
		switch host {
		case "youtu.be":
			if mode == "video" {
				val = path[0]
			}
		case "youtube.com", "www.youtube.com", "m.youtube.com":
			switch {
			case mode == "channel" && strings.HasPrefix(path[0], "@"):
				val = path[0]
			case mode == "channel" && len(path) > 1 && path[0] == "channel":
				val = path[1]
			case mode == "video" && path[0] == "watch":
				val = u.Query().Get("v")
			case mode == "video" && len(path) > 1 && (path[0] == "shorts" || path[0] == "embed"):
				val = path[1]
			}
		}
	}
	if !ytID.MatchString(val) || val == "." || val == ".." || mode == "video" && strings.HasPrefix(val, "@") {
		return "", "", c.UsageError("expected a YouTube query, channel or video ID")
	}
	return mode, val, nil
}

func watch(id string) string { return youtube + "/watch?v=" + url.QueryEscape(id) }

func youtubePosts(ctx context.Context, env c.Env, in c.Input, r *c.EngineResult) ([]c.SocialPost, error) {
	mode, val, err := youtubeInput(in)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "video":
		return video(ctx, env, val, r)
	case "channel":
		return channel(ctx, env, val)
	}
	body, err := fetch(ctx, env, "youtube", youtube+"/results?search_query="+url.QueryEscape(val))
	if err != nil {
		return nil, err
	}
	raw, ok := htmlx.ExtractScriptJSON(body, "ytInitialData")
	if !ok {
		return nil, fmt.Errorf("YouTube did not return public search data")
	}
	var tree any
	if err := json.Unmarshal(raw, &tree); err != nil {
		return nil, err
	}
	var posts []c.SocialPost
	seen := map[string]bool{}
	var walk func(any)
	walk = func(node any) {
		if len(posts) >= in.Limit {
			return
		}
		switch v := node.(type) {
		case []any:
			for _, child := range v {
				walk(child)
			}
		case map[string]any:
			if item, ok := v["videoRenderer"].(map[string]any); ok {
				id, _ := item["videoId"].(string)
				if id != "" && !seen[id] {
					seen[id] = true
					posts = append(posts, c.SocialPost{
						Platform: "youtube", ID: id, URL: watch(id), Title: ytText(item["title"]),
						Channel: cmp.Or(ytText(item["ownerText"]), ytText(item["longBylineText"]), ytText(item["shortBylineText"])),
						Views:   viewCount(ytText(item["viewCountText"])), PublishedAt: ytText(item["publishedTimeText"]),
						Duration: ytText(item["lengthText"]),
					})
				}
				return
			}
			for _, k := range slices.Sorted(maps.Keys(v)) {
				walk(v[k])
			}
		}
	}
	walk(tree)
	return posts, nil
}

func ytText(node any) string {
	obj, _ := node.(map[string]any)
	if text, ok := obj["simpleText"].(string); ok {
		return text
	}
	var b strings.Builder
	runs, _ := obj["runs"].([]any)
	for _, part := range runs {
		run, _ := part.(map[string]any)
		s, _ := run["text"].(string)
		b.WriteString(s)
	}
	return b.String()
}
func viewCount(s string) int64 {
	first, _, _ := strings.Cut(s, " ")
	n, _ := strconv.ParseInt(strings.ReplaceAll(first, ",", ""), 10, 64)
	return n
}

func channel(ctx context.Context, env c.Env, id string) ([]c.SocialPost, error) {
	if strings.HasPrefix(id, "@") {
		target := youtube + "/" + url.PathEscape(id)
		body, err := fetch(ctx, env, "youtube", target)
		if err != nil {
			return nil, err
		}
		doc := htmlx.Parse(body, "")
		id, _ = doc.First(`meta[itemprop="channelId"]`).Attr("content")
		if id == "" {
			id, _ = strings.CutPrefix(htmlx.ExtractMeta(doc, target).Canonical, youtube+"/channel/")
		}
		if !ytID.MatchString(id) {
			return nil, c.NotFoundError("channel ID not published on handle page")
		}
	}
	body, err := fetch(ctx, env, "youtube", youtube+"/feeds/videos.xml?channel_id="+url.QueryEscape(id))
	if err != nil {
		return nil, err
	}
	var feed struct {
		XMLName xml.Name `xml:"feed"`
		Author  string   `xml:"author>name"`
		Entries []struct {
			ID     string `xml:"videoId"`
			Title  string `xml:"title"`
			Date   string `xml:"published"`
			Author string `xml:"author>name"`
			Stats  struct {
				Views int64 `xml:"views,attr"`
			} `xml:"group>community>statistics"`
		} `xml:"entry"`
	}
	if err := xml.Unmarshal(body, &feed); err != nil {
		return nil, err
	}
	var out []c.SocialPost
	for _, v := range feed.Entries {
		out = append(out, c.SocialPost{Platform: "youtube", ID: v.ID, URL: watch(v.ID), Title: v.Title, PublishedAt: v.Date, Channel: cmp.Or(v.Author, feed.Author), Views: v.Stats.Views})
	}
	return out, nil
}

func video(ctx context.Context, env c.Env, id string, r *c.EngineResult) ([]c.SocialPost, error) {
	target := watch(id)
	var embed struct {
		Title  string
		Author string `json:"author_name"`
		URL    string `json:"author_url"`
	}
	var embedErr error
	var wg sync.WaitGroup
	wg.Go(func() {
		embedErr = readJSON(ctx, env, "youtube", youtube+"/oembed?url="+url.QueryEscape(target)+"&format=json", &embed)
	})
	body, pageErr := fetch(ctx, env, "youtube", target)
	wg.Wait()
	if embedErr != nil && pageErr != nil {
		return nil, embedErr
	}
	if err := cmp.Or(embedErr, pageErr); err != nil {
		r.Warn(err.Error(), true)
	}
	doc := htmlx.Parse(body, "")
	m := htmlx.ExtractMeta(doc, target)
	prop := func(key string) string { v, _ := doc.First(`meta[itemprop="` + key + `"]`).Attr("content"); return v }
	post := c.SocialPost{
		Platform: "youtube", ID: id, URL: target, Title: cmp.Or(embed.Title, m.OpenGraph["title"], m.Title),
		Channel: cmp.Or(embed.Author, m.Author), AuthorURL: embed.URL, Text: m.Description,
		PublishedAt: cmp.Or(prop("datePublished"), m.Published), Views: viewCount(prop("interactionCount")), Duration: prop("duration"),
	}
	if post.Title == "" {
		return nil, c.NotFoundError("no public video metadata")
	}
	return []c.SocialPost{post}, nil
}
