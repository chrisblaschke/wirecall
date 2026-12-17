package search

import (
	"iter"
	"slices"
	"strings"
	"unicode/utf8"
)

var synonyms = func() map[string][]string {
	groups := [][]string{
		{"repo", "repos", "repository", "repositories"},
		{"paper", "papers", "academic", "arxiv"},
		{"sec", "filing", "filings", "edgar", "10k"},
		{"email", "contact"},
		{"scrape", "crawl", "extract"},
		{"whois", "rdap", "dns"},
		{"person", "people", "profile"},
		{"company", "org", "organization"},
		{"news", "article", "articles"},
		{"weather", "forecast"},
		{"package", "packages", "crate", "npm", "pypi"},
	}
	m := make(map[string][]string)
	for _, group := range groups {
		for _, word := range group {
			m[word] = group
		}
	}
	return m
}()

// Boundary padding preserves candidates for short words with interior edits.
func grams(word string) iter.Seq[string] {
	return func(yield func(string) bool) {
		padded := "  " + word + "  "
		for len(padded) >= 3 {
			end := 0
			for range 3 {
				_, size := utf8.DecodeRuneInString(padded[end:])
				end += size
			}
			if !yield(padded[:end]) {
				return
			}
			_, size := utf8.DecodeRuneInString(padded)
			padded = padded[size:]
		}
	}
}

type reason uint8

const (
	exact reason = 1 << iota
	synonym
	prefix
	typo
	exactID
	exactAlias
)

func (idx *Index) expand(term string, add func(string, float64, reason)) {
	addSynonyms := func(token string, weight float64, why reason) {
		for _, word := range synonyms[token] {
			if word != token {
				add(word, weight*0.65, why|synonym)
			}
		}
	}
	add(term, 1, exact)
	addSynonyms(term, 1, 0)
	n := utf8.RuneCountInString(term)
	if n < 3 {
		return
	}
	start, _ := slices.BinarySearch(idx.vocabulary, term)
	for _, word := range idx.vocabulary[start:] {
		if !strings.HasPrefix(word, term) {
			break
		}
		if word != term {
			add(word, 0.55, prefix)
		}
	}
	// Only spend time on edit distance for an unrecognized token.
	if len(idx.postings[term]) != 0 || len(synonyms[term]) != 0 || n > maxFuzzyLength {
		return
	}
	bound := 1
	if n >= 7 {
		bound = 2
	}
	seen := make(map[string]bool)
	for gram := range grams(term) {
		for _, word := range idx.trigrams[gram] {
			if seen[word] || strings.HasPrefix(word, term) {
				continue
			}
			seen[word] = true
			if withinDistance(term, word, bound) {
				add(word, 0.45, typo)
				addSynonyms(word, 0.45, typo)
			}
		}
	}
}

const maxFuzzyLength = 64

// withinDistance computes bounded Levenshtein distance, counting an adjacent
// transposition as one edit. Only cells inside the edit band can succeed.
func withinDistance(a, b string, limit int) bool {
	m, n := utf8.RuneCountInString(a), utf8.RuneCountInString(b)
	if m > maxFuzzyLength || n > maxFuzzyLength || m > n+limit || n > m+limit {
		return false
	}
	x, y := []rune(a), []rune(b)
	var rows [3][maxFuzzyLength + 1]int
	for j := 0; j <= n; j++ {
		rows[0][j] = j
	}
	for i := 1; i <= m; i++ {
		cur, prev, older := &rows[i%3], &rows[(i+2)%3], &rows[(i+1)%3]
		lo, hi := max(1, i-limit), min(n, i+limit)
		cur[0] = i
		if lo > 1 {
			cur[lo-1] = limit + 1
		}
		if hi < n {
			cur[hi+1] = limit + 1
		}
		for j := lo; j <= hi; j++ {
			cost := 0
			if x[i-1] != y[j-1] {
				cost = 1
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && x[i-1] == y[j-2] && x[i-2] == y[j-1] {
				cur[j] = min(cur[j], older[j-2]+1)
			}
		}
	}
	return rows[m%3][n] <= limit
}
