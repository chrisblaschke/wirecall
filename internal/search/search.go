package search

import (
	"cmp"
	"math/bits"
	"slices"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Query filters are conjunctive. Every catalog operation is free and
// read-only; NoKeyOnly drops providers that need configuration first (SEC
// EDGAR's contact User-Agent). Optional tokens count as no key.
type Query struct {
	Text      string `json:"text"`
	Provider  string `json:"provider,omitempty"`
	Category  string `json:"category,omitempty"`
	Tag       string `json:"tag,omitempty"`
	NoKeyOnly bool   `json:"no_key_only,omitempty"`
	Limit     int    `json:"limit,omitempty"`
}

type Result struct {
	Operation     contracts.OperationSpec `json:"operation"`
	ProviderName  string                  `json:"provider_name"`
	Score         float64                 `json:"score"`
	MatchedFields []string                `json:"matched_fields"`
	Reasons       []string                `json:"reasons"`
	NoKey         bool                    `json:"no_key"`
}

func (q Query) allows(d *document) bool {
	if q.NoKeyOnly && !d.noKey {
		return false
	}
	if q.Provider != "" && !strings.EqualFold(q.Provider, d.op.ProviderID) {
		return false
	}
	if q.Category != "" && !strings.EqualFold(q.Category, d.category) {
		return false
	}
	return q.Tag == "" || containsFold(d.tags, q.Tag)
}

func containsFold(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}

type match struct {
	score   float64
	fields  uint16
	reasons reason
}

func (m match) result(d *document) Result {
	n := bits.OnesCount16(m.fields)
	labels := make([]string, n+bits.OnesCount8(uint8(m.reasons)))
	r := Result{
		Operation: d.op, ProviderName: d.providerName, Score: m.score,
		NoKey: d.noKey, MatchedFields: labels[:0:n], Reasons: labels[n:n],
	}
	for i, field := range fields {
		if m.fields&(1<<i) != 0 {
			r.MatchedFields = append(r.MatchedFields, field.name)
		}
	}
	for i, label := range [...]string{"exact", "synonym", "prefix", "typo", "exact ID", "exact alias"} {
		if m.reasons&(1<<i) != 0 {
			r.Reasons = append(r.Reasons, label)
		}
	}
	return r
}

// Search combines terms by relevance. For each query token only its best
// expansion per document contributes, so synonyms cannot multiply the score.
// Empty queries list keyless operations first. Ties use operation ID.
func (idx *Index) Search(q Query) []Result {
	limit := q.Limit
	if limit <= 0 {
		limit = 20
	}
	limit = min(limit, 100)
	text := strings.TrimSpace(q.Text)
	n := len(idx.docs)
	if text == "" {
		// Documents are already in ID order; browse keyless ones first.
		out := make([]Result, 0, min(n, limit))
		for _, noKey := range []bool{true, false} {
			for i := range idx.docs {
				d := &idx.docs[i]
				if d.noKey == noKey && q.allows(d) {
					out = append(out, match{}.result(d))
					if len(out) == limit {
						return out
					}
				}
			}
		}
		return out
	}
	buf := make([]match, 2*n)
	scores, best := buf[:n], buf[n:]
	touched := make([]int, 0, n)
	for _, term := range tokens(text) {
		idx.expand(term, func(word string, weight float64, why reason) {
			for _, hit := range idx.postings[word] {
				m := &best[hit.doc]
				if m.score == 0 {
					touched = append(touched, hit.doc)
				}
				score := hit.score * weight
				if score > m.score {
					*m = match{score, hit.fields, why}
				}
			}
		})
		for _, i := range touched {
			scores[i].score += best[i].score
			scores[i].fields |= best[i].fields
			scores[i].reasons |= best[i].reasons
			best[i] = match{}
		}
		touched = touched[:0]
	}
	hits := touched // scoring is done; reuse the index buffer
	for i := range idx.docs {
		d := &idx.docs[i]
		if !q.allows(d) {
			continue
		}
		m := &scores[i]
		if strings.EqualFold(d.op.ID, text) {
			m.score += 100
			m.fields |= 1
			m.reasons |= exactID
		} else if containsFold(d.op.Aliases, text) {
			m.score += 75
			m.fields |= 2
			m.reasons |= exactAlias
		}
		if m.score == 0 {
			continue
		}
		hits = append(hits, i)
	}
	slices.SortFunc(hits, func(i, j int) int {
		return cmp.Or(cmp.Compare(scores[j].score, scores[i].score), cmp.Compare(i, j))
	})
	hits = hits[:min(limit, len(hits))]
	out := make([]Result, 0, len(hits))
	for _, i := range hits {
		out = append(out, scores[i].result(&idx.docs[i]))
	}
	return out
}
