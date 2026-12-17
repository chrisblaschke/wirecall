package textx

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clip limits text to n Unicode code points without splitting a UTF-8 sequence.
func Clip(text string, n int) string {
	for i := range text {
		if n <= 0 {
			return text[:i]
		}
		n--
	}
	return text
}

type passage struct {
	body   string
	length int
	tf     map[string]int
	score  float64
}

// Excerpt scores passages locally with BM25, then prefers intact phrases,
// proper names and terms appearing together in a single row.
func Excerpt(body, query string, budget int) string {
	if budget <= 0 || body == "" {
		return ""
	}
	terms := queryTerms(query)
	if len(terms) == 0 {
		return Clip(body, budget)
	}
	df := map[string]int{}
	for _, t := range terms {
		df[t] = 0
	}
	var names []string
	for w := range strings.FieldsSeq(query) {
		r, _ := utf8.DecodeRuneInString(w)
		if unicode.IsUpper(r) {
			names = append(names, w)
			if len(names) == 12 {
				break
			}
		}
	}
	phrase := " " + strings.Join(terms, " ") + " "
	var chunks []passage
	total := 0
	for body != "" {
		size := max(256, min(budget, 700))
		span := Clip(body, size)
		if len(span) < len(body) {
			// Avoid breaking lines and words, but don't produce tiny passages.
			floor := len(span) / 2
			if i := strings.LastIndexByte(span, '\n'); i >= floor {
				span = span[:i+1]
			} else if i := strings.LastIndexByte(span, ' '); i >= floor {
				span = span[:i+1]
			}
		}
		body = strings.TrimSpace(body[len(span):])
		p := passage{body: strings.TrimSpace(span), tf: map[string]int{}}
		words := tokens(p.body)
		p.length = len(words)
		total += p.length
		if len(words) > 0 && strings.Contains(" "+strings.Join(words, " ")+" ", phrase) {
			p.score += 2
		}
		for _, w := range words {
			if _, ok := df[w]; ok {
				if p.tf[w] == 0 {
					df[w]++
				}
				p.tf[w]++
			}
		}
		if len(p.tf) > 1 {
			for row := range strings.SplitSeq(p.body, "\n") {
				text := " " + strings.Join(tokens(row), " ") + " "
				count := 0
				for _, w := range terms {
					if strings.Contains(text, " "+w+" ") {
						count++
					}
				}
				if count == len(terms) {
					p.score++
					break
				}
			}
		}
		for _, name := range names {
			if strings.Contains(p.body, name) {
				p.score += .25
			}
		}
		chunks = append(chunks, p)
	}
	const k1, b = 1.2, .75
	for i := range chunks {
		p := &chunks[i]
		relative := float64(p.length) * float64(len(chunks)) / float64(max(1, total))
		for _, term := range terms {
			tf := float64(p.tf[term])
			if tf == 0 {
				continue
			}
			idf := math.Log1p((float64(len(chunks)-df[term]) + .5) / (float64(df[term]) + .5))
			p.score += idf * tf * (k1 + 1) / (tf + k1*(1-b+b*relative))
		}
	}
	slices.SortStableFunc(chunks, func(a, b passage) int { return cmp.Compare(b.score, a.score) })
	var out strings.Builder
	for _, p := range chunks {
		if budget <= 0 || out.Len() > 0 && p.score == 0 {
			break
		}
		if out.Len() > 0 {
			if budget < 4 {
				break
			}
			out.WriteString("\n…\n")
			budget -= 3
		}
		part := p.body
		// For very short output budgets, keep the first query match in view
		// instead of returning the start of a chunk that matched near its end.
		if p.score > 0 && utf8.RuneCountInString(part) > budget {
			lower := strings.ToLower(part)
			first := len(lower)
			for word := range p.tf {
				if i := strings.Index(lower, word); i >= 0 {
					first = min(first, i)
				}
			}
			if first < len(lower) {
				start := utf8.RuneCountInString(lower[:first])
				part = string([]rune(part)[max(0, start-budget/4):])
			}
		}
		part = Clip(part, budget)
		out.WriteString(part)
		budget -= utf8.RuneCountInString(part)
	}
	return out.String()
}
