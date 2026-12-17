package catalog_test

import (
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/chrisblaschke/wirecall/internal/catalog"
)

const manifest = `{
 "id":"books","name":"Library","category":"literature","tags":["public","books"],
 "allowed_origins":["https://books.example:443"],"auth":{"type":"none"},
 "operations":[{
 "id":"books.show","provider_id":"books","name":"Read a book","aliases":["read","shared"],
 "method":"GET","origin":"https://books.example:443","path":"/v1/books/{isbn}.json",
 "params":[{"name":"isbn","in":"path","type":"string","required":true}],
 "tags":["books"],"privacy":{"data_sent":["ISBN"]},
 "output":{},"read_only":true
 }]
}`

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func TestLoadFS(t *testing.T) {
	other := strings.NewReplacer(
		`"books"`, `"art"`,
		`"books.show"`, `"art.find"`,
		`"read"`, `"look","books.show"`,
		`"literature"`, `"arts"`,
		`"type":"none"`, `"type":"user_agent","env_var":"SEC_EDGAR_USER_AGENT"`,
		`"GET"`, `"HEAD"`,
		`"https://books.example:443"]`, `"https://books.example:443","https://a.example"]`,
	).Replace(manifest)
	c, err := catalog.LoadFS(fstest.MapFS{
		"a/nested/books.json": file(manifest), "z.json": file(other),
		"a/schema/invalid.json": file("invalid"), "testdata/bad.json": file("invalid"), "skip.txt": file("invalid"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Providers(); len(got) != 2 || got[0].ID != "art" || got[1].ID != "books" {
		t.Fatalf("providers %v", got)
	}
	if got := c.Operations(); len(got) != 2 || got[0].ID != "art.find" || got[1].ID != "books.show" {
		t.Fatalf("operations %v", got)
	}
	for id, want := range map[string]string{"look": "art.find", "books.show": "books.show", "read": "books.show", "shared": "", "missing": ""} {
		op, p, ok := c.OperationWithProvider(id)
		if op.ID != want || ok != (want != "") || p.ID != op.ProviderID {
			t.Errorf("lookup %q returned %q (%q, %t)", id, op.ID, p.ID, ok)
		}
	}
	if _, ok := c.Operation("look"); ok {
		t.Error("canonical lookup accepted alias")
	}
	if _, ok := c.Provider("missing"); ok {
		t.Error("unknown provider found")
	}
	if got, want := c.Categories(), ([]catalog.CategoryCount{{Category: "arts", Count: 1}, {Category: "literature", Count: 1}}); !reflect.DeepEqual(got, want) {
		t.Errorf("categories %v", got)
	}
	if got, want := c.Tags(), ([]catalog.TagCount{{Tag: "art", Count: 1}, {Tag: "books", Count: 1}, {Tag: "public", Count: 2}}); !reflect.DeepEqual(got, want) {
		t.Errorf("tags %v", got)
	}
	origins := []catalog.OriginEntry{
		{Origin: "https://a.example", Providers: []string{"art"}, Operations: []string{}},
		{Origin: "https://books.example:443", Providers: []string{"art", "books"}, Operations: []string{"art.find", "books.show"}},
	}
	if got := c.AllowedOrigins(); !reflect.DeepEqual(got, origins) {
		t.Errorf("origins %v", got)
	}
	if got, want := c.Stats(), (catalog.CatalogStats{Providers: 2, Operations: 2, Keyless: 1, Origins: 2}); got != want {
		t.Errorf("stats %+v", got)
	}
}

func TestDuplicateIDs(t *testing.T) {
	for name, s := range map[string]string{"provider": manifest, "operation": strings.ReplaceAll(manifest, `"books"`, `"art"`)} {
		c, err := catalog.LoadFS(fstest.MapFS{"1.json": file(manifest), "2.json": file(s)})
		if c != nil || err == nil || !strings.Contains(err.Error(), "duplicate "+name) {
			t.Errorf("duplicate %s: %v", name, err)
		}
	}
}

func TestInvalidOrigin(t *testing.T) {
	for _, origin := range []string{
		"http://books.example", "https://*.example", "https://user@host", "https://host/",
		"https://host?", "https://host#", "https://", "https://bad..host", "https://-host",
		"https://host:0", "https://host:0443", "https://host:65536", "https://host:",
		"https://host:abc", "https://host\u0020",
	} {
		data := strings.ReplaceAll(manifest, "https://books.example:443", origin)
		if _, err := catalog.LoadFS(fstest.MapFS{"bad.json": file(data)}); err == nil {
			t.Errorf("accepted %q", origin)
		}
	}
}

func TestInvalidManifest(t *testing.T) {
	for _, tt := range []struct{ name, from, to string }{
		{"unknown field", `"output":{}`, `"output":{"typo":true}`},
		{"misnamed field", `"read_only":true`, `"Read_Only":true`},
		{"duplicate key", `"id":"books"`, `"id":"other","id":"books"`},
		{"trailing object", "}]\n}", "}]\n}{}"},
		{"missing output", `"output":{},`, ""},
		{"missing read_only", `,"read_only":true`, ""},
		{"null boolean", `"read_only":true`, `"read_only":null`},
		{"not read_only", `"read_only":true`, `"read_only":false`},
		{"write method", `"GET"`, `"POST"`},
		{"delete method", `"GET"`, `"DELETE"`},
		{"trace method", `"GET"`, `"TRACE"`},
		{"empty name", `"Library"`, `" "`},
		{"unknown provider", `"provider_id":"books"`, `"provider_id":"other"`},
		{"undeclared origin", `"origin":"https://books.example:443"`, `"origin":"https://books.example"`},
		{"duplicate origin", `"https://books.example:443"]`, `"https://books.example:443","https://books.example:443"]`},
		{"bad auth", `"none"`, `"unknown"`},
		{"paid header auth", `{"type":"none"}`, `{"type":"header","env_var":"KEY"}`},
		{"paid query auth", `{"type":"none"}`, `{"type":"query","env_var":"KEY"}`},
		{"paid basic auth", `{"type":"none"}`, `{"type":"basic"}`},
		{"required bearer", `{"type":"none"}`, `{"type":"bearer","env_var":"GITHUB_TOKEN"}`},
		{"foreign bearer", `{"type":"none"}`, `{"type":"bearer","env_var":"OPENAI_API_KEY","optional":true}`},
		{"removed auth_override", `"output":{}`, `"auth_override":{"type":"none"},"output":{}`},
		{"removed pricing", `"output":{}`, `"pricing":{"model":"free"},"output":{}`},
		{"removed idempotent", `"read_only":true`, `"read_only":true,"idempotent":true`},
		{"removed async_job", `"output":{}`, `"async_job":{},"output":{}`},
		{"removed side_effects", `"data_sent":["ISBN"]`, `"data_sent":["ISBN"],"side_effects":"read_only"`},
		{"removed pricing_url", `"auth":`, `"pricing_url":"https://x.example","auth":`},
		{"missing privacy", `"privacy":{"data_sent":["ISBN"]},`, ""},
		{"empty disclosure", `["ISBN"]`, `[]`},
		{"blank disclosure", `["ISBN"]`, `[" "]`},
		{"cursor pagination", `"output":{}`, `"pagination":{"style":"cursor"},"output":{}`},
		{"link pagination", `"output":{}`, `"pagination":{"style":"link"},"output":{}`},
		{"body param", `"in":"path"`, `"in":"body"`},
		{"header param", `"in":"path"`, `"in":"header"`},
		{"missing binding", "{isbn}", "{id}"},
		{"wrong binding", `"in":"path"`, `"in":"query"`},
		{"unused binding", "{isbn}", "all"},
		{"bad template", "{isbn}", "{isbn}}"},
		{"bad path", "/v1/books", "//v1/books"},
		{"duplicate param", `"params":[`, `"params":[{"name":"isbn","in":"query","type":"number"},`},
		{"invalid type", `"string"`, `"word"`},
		{"invalid rate", `"auth":`, `"rate_limit":{"requests_per_minute":0},"auth":`},
		{"invalid date", `"auth":`, `"verified_date":"2026-02-30","auth":`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := strings.Replace(manifest, tt.from, tt.to, 1)
			c, err := catalog.LoadFS(fstest.MapFS{"bad.json": file(data)})
			if err == nil || c != nil || !strings.Contains(err.Error(), "bad.json") {
				t.Fatalf("expected failure identifying manifest, got %v", err)
			}
		})
	}
}
