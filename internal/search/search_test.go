package search_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/chrisblaschke/wirecall/internal/catalog"
	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/search"
)

func index(t testing.TB, extra int) *search.Index {
	t.Helper()
	p := contracts.ProviderSpec{
		ID: "lab", Name: "Observatory", Category: "research", Tags: []string{"public"},
		AllowedOrigins: []string{"https://lab.example"}, Auth: contracts.AuthSpec{Type: "bearer", EnvVar: "GITHUB_TOKEN", Optional: true},
	}
	p.Operations = []contracts.OperationSpec{
		{ID: "lab.weather", Name: "Daily forecast", Aliases: []string{"sky report"}, Summary: "Find rainfall totals", Description: "Historical temperatures", Params: []contracts.ParamSpec{{Name: "latitude", In: "query", Type: "number"}}, Category: "climate", Tags: []string{"outdoors"}},
		{ID: "lab.repository", Name: "Browse sources", Tags: []string{"code"}},
		{ID: "lab.archive", Name: "Browse academic journals", Description: "Check weather and astronomy"},
		{ID: "lab.records", Name: "Browse EDGAR"},
		{ID: "lab.edit", Name: "Update contact"},
		{ID: "lab.beta", Name: "Duplicate listing"},
		{ID: "lab.alpha", Name: "Duplicate listing"},
	}
	topics := []string{"profile", "extract", "rdap", "articles", "organization", "npm", "academic", "contact"}
	for i := range extra {
		topic := topics[i%len(topics)]
		p.Operations = append(p.Operations, contracts.OperationSpec{
			ID: fmt.Sprintf("lab.%s.list%d", topic, i), Name: "Browse " + topic, Summary: "Find and filter recent entries",
			Description: "Search the archive and return matching items sorted by date", Tags: []string{topic},
		})
	}
	// A provider that needs configuration before it runs (like SEC EDGAR).
	v := contracts.ProviderSpec{
		ID: "vault", Name: "Vault", Category: "finance", Tags: []string{"public"},
		AllowedOrigins: []string{"https://vault.example"}, Auth: contracts.AuthSpec{Type: "user_agent", EnvVar: "SEC_EDGAR_USER_AGENT"},
		Operations: []contracts.OperationSpec{{ID: "vault.ledger", Name: "Read ledger"}},
	}
	fsys := fstest.MapFS{}
	for _, prov := range []*contracts.ProviderSpec{&p, &v} {
		for i := range prov.Operations {
			op := &prov.Operations[i]
			op.ProviderID = prov.ID
			op.Origin = prov.AllowedOrigins[0]
			op.Path = "/items"
			op.Method = "GET"
			op.ReadOnly = true
			op.Privacy.DataSent = []string{"query"}
		}
		data, err := json.Marshal(prov)
		if err != nil {
			t.Fatal(err)
		}
		fsys[prov.ID+".json"] = &fstest.MapFile{Data: data}
	}
	c, err := catalog.LoadFS(fsys)
	if err != nil {
		t.Fatal(err)
	}
	return search.NewIndex(c)
}

func TestSearchRankingAndExplanations(t *testing.T) {
	idx := index(t, 0)
	for _, tc := range []struct{ text, want, field, reason string }{
		{"lab.weather", "lab.weather", "id", "exact ID"},
		{"SkY REPORT", "lab.weather", "aliases", "exact alias"},
		{"weather", "lab.weather", "id", "exact"},
		{"daily", "lab.weather", "name", "exact"},
		{"rainfall", "lab.weather", "summary", "exact"},
		{"temperatures", "lab.weather", "description", "exact"},
		{"climate", "lab.weather", "category", "exact"},
		{"outdoors", "lab.weather", "tags", "exact"},
		{"latitude", "lab.weather", "params", "exact"},
		{"wether", "lab.weather", "id", "typo"},
		{"weahter", "lab.weather", "id", "typo"},
		{"weat", "lab.weather", "id", "prefix"},
		{"repositry", "lab.repository", "id", "typo"},
		{"repsoitry", "lab.repository", "id", "typo"},
		{"repo", "lab.repository", "id", "synonym"},
		{"paper", "lab.archive", "name", "synonym"},
		{"10k", "lab.records", "name", "synonym"},
		{"email", "lab.edit", "name", "synonym"},
		{"emial", "lab.edit", "name", "typo"},
	} {
		t.Run(tc.text, func(t *testing.T) {
			got := idx.Search(search.Query{Text: tc.text})
			if len(got) == 0 {
				t.Fatal("no matches")
			}
			r := got[0]
			if r.Operation.ID != tc.want || r.ProviderName != "Observatory" || r.Score <= 0 || !slices.Contains(r.MatchedFields, tc.field) || !slices.Contains(r.Reasons, tc.reason) {
				t.Errorf("top match %s (%g, %v, %v), want %s (%s, %s)", r.Operation.ID, r.Score, r.MatchedFields, r.Reasons, tc.want, tc.field, tc.reason)
			}
		})
	}
	if got := idx.Search(search.Query{Text: "zzzzzzzzzzz"}); len(got) != 0 {
		t.Errorf("unrelated result %s", got[0].Operation.ID)
	}
	if got := idx.Search(search.Query{Text: "Observatory"}); len(got) != 7 || !slices.Contains(got[0].MatchedFields, "provider_name") {
		t.Error("provider name lookup failed")
	}
}

func TestFilters(t *testing.T) {
	idx := index(t, 0)
	for _, tc := range []struct {
		q    search.Query
		want []string
	}{
		{search.Query{}, []string{"lab.alpha", "lab.archive", "lab.beta", "lab.edit", "lab.records", "lab.repository", "lab.weather", "vault.ledger"}},
		{search.Query{Text: "weather", Provider: "LAB", Category: "CLIMATE", Tag: "outdoors", NoKeyOnly: true}, []string{"lab.weather"}},
		{search.Query{Category: "finance", Tag: "PUBLIC"}, []string{"vault.ledger"}},
		{search.Query{Provider: "vault", NoKeyOnly: true}, nil},
		{search.Query{Text: "browse", Tag: "code", NoKeyOnly: true}, []string{"lab.repository"}},
		{search.Query{Provider: "unknown"}, nil},
		{search.Query{Text: "weather", Tag: "code"}, nil},
		{search.Query{Text: "weather", Category: "research"}, []string{"lab.archive"}},
	} {
		var ids []string
		for _, r := range idx.Search(tc.q) {
			ids = append(ids, r.Operation.ID)
		}
		if !slices.Equal(ids, tc.want) {
			t.Errorf("%+v got %v want %v", tc.q, ids, tc.want)
		}
	}
	if r := idx.Search(search.Query{Text: "sky report"})[0]; !r.NoKey {
		t.Error("an optional token must count as no key")
	}
	if r := idx.Search(search.Query{Text: "ledger"})[0]; r.Operation.ID != "vault.ledger" || r.NoKey {
		t.Error("a required User-Agent must not count as no key")
	}
}

func TestDeterministicTies(t *testing.T) {
	q := search.Query{Text: "duplicate listing"}
	first := index(t, 0).Search(q)
	if len(first) != 2 || first[0].Operation.ID != "lab.alpha" || first[1].Operation.ID != "lab.beta" || first[0].Score != first[1].Score {
		t.Fatal("tie not resolved by ID")
	}
	for range 10 {
		if !reflect.DeepEqual(first, index(t, 0).Search(q)) {
			t.Fatal("results changed on rebuild")
		}
	}
}

func TestSearchResultStorage(t *testing.T) {
	idx := index(t, 0)
	q := search.Query{Text: "lab.weather"}
	r := idx.Search(q)[0]
	reasons := slices.Clone(r.Reasons)
	r.MatchedFields = append(r.MatchedFields, "extra")
	if !slices.Equal(r.Reasons, reasons) {
		t.Fatal("appending a field overwrote a reason")
	}
	r.Reasons[0] = "changed"
	if !slices.Equal(idx.Search(q)[0].Reasons, reasons) {
		t.Fatal("search reused a caller's results")
	}
	browse := idx.Search(search.Query{Text: "  ", Limit: 1})
	if len(browse) != 1 || browse[0].Operation.ID != "lab.alpha" || browse[0].MatchedFields == nil || browse[0].Reasons == nil {
		t.Fatal(browse)
	}
}

func TestConcurrentSearch(t *testing.T) {
	idx := index(t, 40)
	for _, term := range []string{"repsoitry", "emial", "paper news", "weat", "sky report", ""} {
		t.Run(term, func(t *testing.T) {
			t.Parallel()
			q := search.Query{Text: term}
			first := idx.Search(q)
			for range 10 {
				if !reflect.DeepEqual(first, idx.Search(q)) {
					t.Fatalf("results changed for %q", term)
				}
			}
		})
	}
}

func TestLimits(t *testing.T) {
	idx := index(t, 120)
	for limit, want := range map[int]int{-1: 20, 0: 20, 1: 1, 77: 77, 101: 100} {
		if got := len(idx.Search(search.Query{Text: "entries", Limit: limit})); got != want {
			t.Errorf("limit %d: got %d want %d", limit, got, want)
		}
	}
}

func BenchmarkSearch(b *testing.B) {
	idx := index(b, 505) // 512 operations, index construction excluded.
	for _, tc := range []struct {
		name string
		q    search.Query
	}{
		{"Exact", search.Query{Text: "lab.weather"}},
		{"Synonyms", search.Query{Text: "paper news"}},
		{"Typo", search.Query{Text: "repositry"}},
		{"Prefix", search.Query{Text: "artic"}},
		{"Filtered", search.Query{Text: "recent entries", Tag: "npm", NoKeyOnly: true}},
		{"Browse", search.Query{NoKeyOnly: true}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if len(idx.Search(tc.q)) == 0 {
					b.Fatal("no results")
				}
			}
		})
	}
}
