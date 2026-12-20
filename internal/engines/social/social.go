package social

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/engines/webpage"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
)

// Display-only links; the network clients use only origins.go.
var nonEgressURIs = struct{ hn, bluesky string }{"https://news.ycombinator.com/item?id=", "https://bsky.app/profile/"}

type engine struct{ spec c.EngineSpec }

func Engines(index []c.SourceSpec) []c.Engine {
	var engines []c.Engine
	register := func(name, summary string, sources []c.SourceSpec, args ...c.ArgSpec) {
		query := c.ArgSpec{Name: "query", Help: "Search words", Kind: c.ArgString, Positional: true, Required: name != "youtube" && name != "hn"}
		sample := "sqlite"
		s := c.EngineSpec{Path: []string{"social", name}, Summary: summary, ItemType: c.ItemPost, DefaultLimit: 20, MaxLimit: 100, MaxRequests: 8, Sources: sources, Args: append([]c.ArgSpec{query}, args...),
			MCP:      &c.MCPSpec{Tool: "social_" + name, Title: summary, Description: summary, ReadOnly: true, OpenWorld: true},
			Examples: []c.Example{{Title: summary, CLI: "wirecall social " + name + " " + sample, Args: map[string]any{"query": sample}}}}
		engines = append(engines, engine{s})
	}
	since := c.ArgSpec{Name: "since", Kind: c.ArgDuration, Help: "Look back this far (e.g. 7d or 24h)"}
	register("hn", "Search Hacker News stories and comments", []c.SourceSpec{source("hn", algolia, "query, time and tag filters"), source("hn.thread", firebase, "hiring thread ID when --hiring")},
		c.ArgSpec{Name: "sort", Kind: c.ArgEnum, Enum: []string{"relevance", "date"}, Default: "relevance", Help: "Sort order"},
		c.ArgSpec{Name: "tags", Kind: c.ArgEnum, Enum: []string{"story", "comment", "ask_hn", "show_hn", "job"}, Help: "HN tag"},
		since, c.ArgSpec{Name: "hiring", Kind: c.ArgBool, Help: "Search the latest Who is hiring? thread"})
	register("youtube", "Search YouTube or read a channel feed or video", []c.SourceSpec{source("youtube", youtube, "query, channel or video identifier")},
		c.ArgSpec{Name: "channel", Kind: c.ArgString, Help: "Channel ID, @handle or channel URL"},
		c.ArgSpec{Name: "video", Kind: c.ArgString, Help: "Video ID or watch URL"})
	register("news", "Search Google News RSS and the GDELT index", []c.SourceSpec{source("gnews", gnews, "query, time, country and language"), source("gdelt", gdelt, "query and time filter")},
		since, c.ArgSpec{Name: "lang", Kind: c.ArgString, Default: "en", Help: "Google News language"}, c.ArgSpec{Name: "country", Kind: c.ArgString, Default: "US", Help: "Google News country"}, c.ArgSpec{Name: "source", Kind: c.ArgList, Help: "gnews,gdelt"})
	var reddit []c.SourceSpec
	for _, s := range index {
		if s.ID == "index.bing" || s.ID == "index.ddg" {
			reddit = append(reddit, s)
		}
	}
	register("reddit", "Find indexed Reddit links without contacting Reddit", reddit,
		c.ArgSpec{Name: "sub", Kind: c.ArgString, Help: "Restrict to a subreddit"},
		c.ArgSpec{Name: "time", Kind: c.ArgEnum, Enum: []string{"day", "week", "month", "year"}, Help: "Index time filter"})
	register("bluesky", "Search public Bluesky posts when available", []c.SourceSpec{source("bluesky", bsky, "search query and result limit")})
	return engines
}

func (e engine) Spec() c.EngineSpec { return e.spec }

var subName = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

func (e engine) Plan(in c.Input) (c.EnginePlan, error) {
	p := c.EnginePlan{Command: e.spec.Name(), MaxRequests: e.spec.MaxRequests}
	name := e.spec.Path[1]
	if name == "youtube" {
		if _, _, err := youtubeInput(in); err != nil {
			return p, err
		}
	} else if strings.TrimSpace(in.String("query")) == "" && !(name == "hn" && in.Bool("hiring", false)) {
		return p, c.UsageError("a query is required")
	}
	if name == "reddit" && in.String("sub") != "" && !subName.MatchString(in.String("sub")) {
		return p, c.UsageError("invalid subreddit")
	}
	if name == "news" && len(in.List("source")) > 0 {
		if len(in.Sources) > 0 {
			return p, c.UsageError("choose --source or --sources, not both")
		}
		in.Sources = in.List("source")
	}
	if name == "hn" && len(in.Sources) > 0 && !slices.Contains(in.Sources, "hn") {
		return p, c.UsageError("HN search needs the hn source")
	}
	if name == "news" {
		for _, id := range in.Sources {
			if id != "gnews" && id != "gdelt" {
				return p, c.UsageError("unknown news source: " + id)
			}
		}
	}
	for _, src := range e.spec.Sources {
		if !in.UseSource(src) || src.ID == "hn.thread" && (!in.Bool("hiring", false) || in.String("query") != "") {
			continue
		}
		p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassFixed, Kind: c.EventHTTP, Method: "GET", Source: src.ID, Target: src.Origins[0], Sends: src.Sends})
	}
	if name == "reddit" && len(in.Sources) > 0 && len(p.Targets) == 0 {
		return p, c.UsageError("no enabled search engines")
	}
	if name == "reddit" && !in.NoIndex {
		p.Targets = append(p.Targets, c.PlannedAction{Class: c.ClassLocal, Kind: c.EventHTTP, Source: "local", Target: "WIRECALL_SEARCH_URL (if configured)", Sends: []string{"site-restricted query"}})
	}
	if len(p.Targets) == 0 {
		return p, c.UsageError("no enabled sources")
	}
	return p, nil
}

const redditWarning = "Reddit disabled logged-out JSON/RSS access in May 2026; results are search-engine index hits only."

func (e engine) Run(ctx context.Context, in c.Input, env c.Env) c.EngineResult {
	r := c.NewResult(e.spec.Name())
	name := e.spec.Path[1]
	if name == "reddit" {
		r.Warn(redditWarning, false)
	}
	p, err := e.Plan(in)
	if err != nil {
		r.Fail(err)
		return r
	}
	if in.Limit <= 0 {
		in.Limit = e.spec.DefaultLimit
	}
	var posts []c.SocialPost
	switch name {
	case "hn":
		posts, err = hnPosts(ctx, env, in)
	case "youtube":
		posts, err = youtubePosts(ctx, env, in, &r)
	case "news":
		posts, err = newsPosts(ctx, env, in, p.Targets, &r)
	case "bluesky":
		posts, err = blueskyPosts(ctx, env, in)
		if err != nil {
			r.Warn("Bluesky search unavailable; the public endpoint may require authentication.", true)
		}
	case "reddit":
		if env.Search == nil {
			r.Fail(c.UsageError("Reddit needs a search index"))
			return r
		}
		site := "reddit.com"
		if sub := in.String("sub"); sub != "" {
			site += "/r/" + sub
		}
		var engines []string
		for _, t := range p.Targets {
			if t.Class == c.ClassFixed {
				engines = append(engines, strings.TrimPrefix(t.Source, "index."))
			}
		}
		q := c.SearchQuery{Query: "site:" + site + " " + in.String("query"), Engines: engines, TimeRange: in.String("time"), Limit: in.Limit}
		rep, searchErr := env.Search.SearchDetailed(ctx, q)
		rep.Record(&r)
		err = searchErr
		for _, h := range rep.Hits {
			u, parseErr := url.Parse(h.URL)
			if parseErr != nil || !(u.Hostname() == "reddit.com" || strings.HasSuffix(u.Hostname(), ".reddit.com")) {
				continue
			}
			if sub := in.String("sub"); sub != "" && !strings.HasPrefix(strings.ToLower(u.Path), "/r/"+strings.ToLower(sub)+"/") {
				continue
			}
			posts = append(posts, c.SocialPost{
				Platform: name, URL: h.URL, Title: h.Title, Text: h.Snippet,
				Channel: in.String("sub"), PublishedAt: h.Published,
				Evidence: []c.Evidence{{Field: "url", URL: h.URL, Source: "index." + h.Engine, Method: c.MethodIndexSnippet}},
			})
		}
		if err != nil && len(posts) > 0 && len(rep.Warnings) > 0 {
			err = nil
		}
	}
	if err != nil {
		if len(posts) == 0 {
			r.Fail(err)
		} else {
			r.Warn(err.Error(), true)
		}
	}
	for _, post := range posts[:min(in.Limit, len(posts))] {
		r.Add(post)
	}
	return r
}

func fetch(ctx context.Context, env c.Env, id, target string) ([]byte, error) {
	resp, err := env.Net.Fetch(ctx, c.HTTPRequest{Source: id, URL: target, Method: "GET"})
	if err != nil {
		return nil, err
	}
	if resp.Status == 404 {
		return nil, c.NotFoundError(id + ": not found")
	}
	if resp.Status >= 400 {
		msg := fmt.Sprintf("%s: HTTP %d", id, resp.Status)
		if slices.Contains([]int{401, 403, 429}, resp.Status) {
			return nil, &c.NetError{Kind: c.ErrWalled, Status: resp.Status, Msg: msg}
		}
		return nil, fmt.Errorf("%s", msg)
	}
	if resp.Truncated {
		return nil, &c.NetError{Kind: c.ErrTooLarge, Msg: "truncated " + id + " response"}
	}
	if err := webpage.CheckHTML(resp); err != nil {
		return nil, err
	}
	return resp.Body, nil
}
func readJSON(ctx context.Context, env c.Env, src, target string, out any) error {
	body, err := fetch(ctx, env, src, target)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

type hnHit struct {
	ObjectID, Title, URL, Author string
	Comment                      string `json:"comment_text"`
	Story                        string `json:"story_text"`
	StoryTitle                   string `json:"story_title"`
	Created                      string `json:"created_at"`
	Comments                     int    `json:"num_comments"`
	Points                       int
}

func hnPosts(ctx context.Context, env c.Env, in c.Input) ([]c.SocialPost, error) {
	base := algolia + "/api/v1/search"
	v := url.Values{"query": {in.String("query")}, "hitsPerPage": {strconv.Itoa(in.Limit)}}
	if d := in.Duration("since", 0); d > 0 {
		v.Set("numericFilters", "created_at_i>"+strconv.FormatInt(env.Time().Add(-d).Unix(), 10))
	}
	if tag := in.String("tags"); tag != "" {
		v.Set("tags", tag)
	}
	var data struct{ Hits []hnHit }
	if in.Bool("hiring", false) {
		lookup := base + "_by_date?query=Who+is+hiring&tags=story%2Cauthor_whoishiring"
		if err := readJSON(ctx, env, "hn", lookup, &data); err != nil {
			return nil, err
		}
		var id string
		for _, hit := range data.Hits {
			if strings.Contains(strings.ToLower(hit.Title), "who is hiring?") {
				id = hit.ObjectID
				break
			}
		}
		if _, err := strconv.ParseUint(id, 10, 64); err != nil {
			return nil, c.NotFoundError("no current hiring thread found")
		}
		if in.String("query") == "" && (len(in.Sources) == 0 || slices.Contains(in.Sources, "hn.thread")) {
			var item struct {
				Title, By, Text    string
				Score, Descendants int
			}
			target := firebase + "/v0/item/" + id + ".json"
			if err := readJSON(ctx, env, "hn.thread", target, &item); err != nil {
				return nil, err
			}
			if item.Title == "" {
				return nil, c.NotFoundError("hiring thread unavailable")
			}
			return []c.SocialPost{{Platform: "hn", ID: id, URL: nonEgressURIs.hn + id, Title: item.Title, Author: item.By,
				Text: htmlx.Parse([]byte(item.Text), "").Text(), Points: item.Score, Comments: item.Descendants,
				Evidence: []c.Evidence{{Field: "id", Source: "hn.thread", Method: c.MethodAPI, URL: target}}}}, nil
		}
		v.Set("tags", "comment,story_"+id)
		data.Hits = nil
	}
	if in.String("sort") == "date" {
		base += "_by_date"
	}
	target := base + "?" + v.Encode()
	if err := readJSON(ctx, env, "hn", target, &data); err != nil {
		return nil, err
	}
	var out []c.SocialPost
	for _, h := range data.Hits {
		body := htmlx.Parse([]byte(cmp.Or(h.Comment, h.Story)), "").Text()
		out = append(out, c.SocialPost{
			Platform: "hn", ID: h.ObjectID, URL: cmp.Or(h.URL, nonEgressURIs.hn+h.ObjectID),
			Title: cmp.Or(h.Title, h.StoryTitle), Author: h.Author, Text: body,
			PublishedAt: h.Created, Points: h.Points, Comments: h.Comments,
			Evidence: []c.Evidence{{Field: "id", Source: "hn", Method: c.MethodAPI, URL: target}},
		})
	}
	return out, nil
}

func blueskyPosts(ctx context.Context, env c.Env, in c.Input) ([]c.SocialPost, error) {
	target := bsky + "/xrpc/app.bsky.feed.searchPosts?" + url.Values{"q": {in.String("query")}, "limit": {strconv.Itoa(in.Limit)}}.Encode()
	var data struct {
		Posts []struct {
			URI    string
			Author struct{ Handle string }
			Record struct{ Text, CreatedAt string }
		}
	}
	if err := readJSON(ctx, env, "bluesky", target, &data); err != nil {
		return nil, err
	}
	var out []c.SocialPost
	for _, p := range data.Posts {
		author := nonEgressURIs.bluesky + url.PathEscape(p.Author.Handle)
		out = append(out, c.SocialPost{Platform: "bluesky", ID: p.URI, Author: p.Author.Handle, AuthorURL: author, URL: author + "/post/" + p.URI[strings.LastIndex(p.URI, "/")+1:], Text: p.Record.Text, PublishedAt: p.Record.CreatedAt})
	}
	return out, nil
}
