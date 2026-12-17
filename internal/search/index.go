// Package search provides offline lexical search over a connector catalog.
package search

import (
	"maps"
	"math"
	"slices"
	"strings"
	"unicode"

	"github.com/chrisblaschke/wirecall/internal/catalog"
	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Index is immutable after construction and supports concurrent searches.
type Index struct {
	docs       []document
	postings   map[string][]posting
	vocabulary []string
	trigrams   map[string][]string
}

type document struct {
	op                     contracts.OperationSpec
	providerName, category string
	tags                   []string
	noKey                  bool
}

type posting struct {
	doc    int
	score  float64
	fields uint16
}

var fields = []struct {
	name   string
	weight float64
}{
	{"id", 10}, {"aliases", 9}, {"name", 6}, {"summary", 3}, {"description", 1},
	{"category", 2}, {"tags", 4}, {"provider_name", 3}, {"params", 2},
}

func tokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsNumber(r) })
}

// NewIndex computes BM25 scores once, with a boost for each distinct
// field containing the term. Postings are in operation ID order.
func NewIndex(c *catalog.Catalog) *Index {
	ops := c.Operations()
	idx := &Index{
		docs:     make([]document, 0, len(ops)),
		postings: make(map[string][]posting),
		trigrams: make(map[string][]string),
	}
	lengths := make([]int, len(ops))
	total := 0
	for i, op := range ops {
		p, _ := c.Provider(op.ProviderID)
		doc := document{
			op: op, providerName: p.Name, category: catalog.Category(op, p),
			tags: catalog.Tags(op, p), noKey: catalog.NoKey(p),
		}
		idx.docs = append(idx.docs, doc)
		params := make([]string, len(op.Params))
		for j, param := range op.Params {
			params[j] = param.Name
		}
		values := [...]string{
			op.ID, strings.Join(op.Aliases, " "), op.Name, op.Summary, op.Description,
			doc.category, strings.Join(doc.tags, " "), p.Name, strings.Join(params, " "),
		}
		for f, value := range values {
			for _, term := range tokens(value) {
				lengths[i]++
				list := idx.postings[term]
				if len(list) == 0 || list[len(list)-1].doc != i {
					list = append(list, posting{doc: i})
					idx.postings[term] = list
				}
				hit := &list[len(list)-1]
				hit.score++ // term frequency until normalization below
				hit.fields |= 1 << f
			}
		}
		total += lengths[i]
	}
	idx.vocabulary = slices.Sorted(maps.Keys(idx.postings))
	const k1, b = 1.2, 0.75
	for _, term := range idx.vocabulary {
		list := idx.postings[term]
		idf := math.Log1p((float64(len(ops)-len(list)) + 0.5) / (float64(len(list)) + 0.5))
		for i, hit := range list {
			boost := 0.0
			for f, field := range fields {
				if hit.fields&(1<<f) != 0 {
					boost += field.weight
				}
			}
			relativeLength := float64(lengths[hit.doc]) * float64(len(ops)) / float64(total)
			tf := hit.score
			list[i].score = boost * idf * tf * (k1 + 1) / (tf + k1*(1-b+b*relativeLength))
		}
	}
	// Include synonyms in typo candidates even when only another spelling
	// occurs in the catalog (e.g. "repositry" when only "repo" appears).
	candidates := slices.Clone(idx.vocabulary)
	for _, term := range slices.Sorted(maps.Keys(synonyms)) {
		if len(idx.postings[term]) == 0 {
			candidates = append(candidates, term)
		}
	}
	for _, term := range candidates {
		for gram := range grams(term) {
			words := idx.trigrams[gram]
			if len(words) == 0 || words[len(words)-1] != term {
				idx.trigrams[gram] = append(words, term)
			}
		}
	}
	return idx
}
