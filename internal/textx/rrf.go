package textx

import (
	"cmp"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func family(name string) string {
	name = strings.ToLower(name)
	switch name {
	case "bing", "bing rss", "yahoo", "ddg", "duckduckgo", "duckduckgo web", "ecosia", "qwant":
		return "bing"
	}
	return name
}

// Fuse applies reciprocal rank fusion (k=60) with one best vote per
// independent index. Stable input order breaks ties, not response timing.
func Fuse(query string, lists ...[]contracts.SearchHit) []contracts.SearchHit {
	type record struct {
		hit  contracts.SearchHit
		u    *url.URL
		best map[string]float64
	}
	var records []*record
	byURL := make(map[string]*record)
	for _, list := range lists {
		for i, h := range list {
			u := canonical(Unwrap(h.URL))
			if u == nil {
				continue
			}
			key := urlKey(*u)
			if h.Rank <= 0 {
				h.Rank = i + 1
			}
			engines := h.Engines
			if len(engines) == 0 {
				engines = []string{h.Engine}
			}
			rec := byURL[key]
			if rec == nil {
				h.Score = 0
				h.Engines = nil
				h.URL = u.String()
				rec = &record{h, u, map[string]float64{}}
				byURL[key] = rec
				records = append(records, rec)
			}
			r := &rec.hit
			if h.Rank < r.Rank {
				r.Rank = h.Rank
				r.Engine = h.Engine
				r.URL, rec.u = u.String(), u
				r.Title = cmp.Or(h.Title, r.Title)
			}
			if len(h.Snippet) > len(r.Snippet) {
				r.Snippet = h.Snippet
			}
			r.Published = cmp.Or(r.Published, h.Published)
			vote := 1 / (60 + float64(h.Rank))
			for _, engine := range engines {
				if !slices.Contains(r.Engines, engine) {
					r.Engines = append(r.Engines, engine)
				}
				f := family(engine)
				if vote > rec.best[f] {
					r.Score += vote - rec.best[f]
					rec.best[f] = vote
				}
			}
		}
	}
	if len(records) == 0 {
		return nil
	}
	if q := newLexicalQuery(query); len(q.words) > 0 {
		for _, rec := range records {
			rec.hit.Score = q.score(rec.hit, rec.u, rec.best["wikipedia"])
		}
	}
	// Sort the pointers, then copy each full hit only once.
	slices.SortStableFunc(records, func(a, b *record) int { return cmp.Compare(b.hit.Score, a.hit.Score) })
	hits := make([]contracts.SearchHit, len(records))
	for i, rec := range records {
		hits[i] = rec.hit
		hits[i].Rank = i + 1
	}
	return hits
}

func tokens(text string) []string {
	return strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
}
func queryTerms(q string) []string {
	var terms []string
	for word := range strings.FieldsSeq(strings.ToLower(q)) {
		if strings.HasPrefix(word, "site:") || strings.HasPrefix(word, "-") || word == "or" {
			continue
		}
		terms = append(terms, tokens(word)...)
		if len(terms) >= 64 {
			break
		}
	}
	return terms[:min(64, len(terms))]
}

type lexicalQuery struct {
	words, quoted []string
	phrase        string
	jobs          bool
}

func newLexicalQuery(query string) lexicalQuery {
	words := queryTerms(query)
	q := lexicalQuery{words: words, phrase: strings.Join(words, " ")}
	for i, w := range words {
		switch w {
		case "job", "jobs", "career", "careers", "hiring", "vacancy", "vacancies":
			q.jobs = true
		}
		words[i] = " " + w + " "
	}
	for i, p := range strings.Split(strings.ToLower(query), "\"") {
		if i%2 == 1 && p != "" {
			q.quoted = append(q.quoted, " "+strings.Join(tokens(p), " ")+" ")
		}
	}
	return q
}

func (q lexicalQuery) score(h contracts.SearchHit, u *url.URL, wikiVote float64) float64 {
	words, phrase := q.words, q.phrase
	title := " " + strings.Join(tokens(h.Title), " ") + " "
	host := " " + strings.Join(tokens(u.Hostname()), " ") + " "
	hay := title + host + strings.Join(tokens(h.Snippet+" "+u.Path), " ") + " "
	// Even a perfect lexical match is worth less than a quarter of a
	// first-place vote. Title, host and phrase matches break close ties.
	var bonus float64
	coverage := 0
	for i, token := range words {
		if strings.Contains(hay, token) {
			coverage++
			bonus += .001 / float64(len(words))
		}
		if strings.Contains(title, token) {
			bonus += .0008 / float64(len(words))
		}
		if strings.Contains(host, token) {
			bonus += .0004 / float64(len(words))
		}
		if i > 0 && strings.Contains(hay, words[i-1]+token[1:]) {
			bonus += .0006 / float64(len(words)-1)
		}
	}
	if len(words) > 1 && strings.Contains(hay, " "+phrase+" ") {
		bonus += .0005
	}
	for _, p := range q.quoted {
		if strings.Contains(hay, p) {
			bonus += .0005
			break
		}
	}
	score := h.Score + bonus
	if coverage == 0 {
		score *= .2
	} else if wikiVote > 0 && !strings.Contains(title, " "+phrase+" ") {
		// The encyclopedia index often matches unrelated terms in article
		// bodies. Don't demote exact subjects or independent web votes.
		score -= .25 * wikiVote
	}
	// Penalize synthetic result pages, not ordinary article URLs containing keywords.
	path := strings.ToLower(u.Path)
	if u.RawQuery != "" {
		params := u.Query()
		for _, k := range []string{"q", "query", "search", "s", "keywords"} {
			if strings.Join(tokens(params.Get(k)), " ") == phrase {
				return score * .05
			}
		}
	}
	synthetic := strings.Contains(path, "/search/") || strings.Contains(path, "/crossword-solver/") || !q.jobs && strings.Contains(path, "/jobs/")
	if synthetic && strings.Contains(strings.Join(tokens(path), " "), phrase) {
		score *= .1
	}
	return score
}
