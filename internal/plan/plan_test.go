package plan

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func fixture() (contracts.ProviderSpec, contracts.OperationSpec) {
	const host = "https://api.example.org"
	return contracts.ProviderSpec{ID: "books", AllowedOrigins: []string{host}, Auth: contracts.AuthSpec{Type: "bearer", EnvVar: "GITHUB_TOKEN", Optional: true},
			DefaultHeaders: map[string]string{"Accept": "application/json"}},
		contracts.OperationSpec{ID: "books.lookup", ProviderID: "books", Method: "GET", Origin: host, Path: "/books/{title}", ReadOnly: true,
			Privacy: contracts.PrivacySpec{DataSent: []string{"Book title"}},
			Params: []contracts.ParamSpec{
				{Name: "title", In: "path", Required: true, Type: "string"},
				{Name: "lang", In: "query", Type: "string", Default: "en", Enum: []string{"en", "es"}},
			}}
}

func TestPlanDefaultsAndValidation(t *testing.T) {
	p, op := fixture()
	op.Params = append(op.Params,
		contracts.ParamSpec{Name: "count", Type: "integer", In: "query", Default: float64(3)},
		contracts.ParamSpec{Name: "tags", Type: "array", In: "query"},
		contracts.ParamSpec{Name: "ratio", Type: "number", In: "query"},
		contracts.ParamSpec{Name: "meta", Type: "object", In: "query"},
		contracts.ParamSpec{Name: "archived", Type: "boolean", In: "query"})
	args := map[string]any{"title": "abc ?#", "tags": []string{"one", "two"}, "ratio": 0.2, "meta": map[string]any{"n": 1}, "archived": false}
	b, err := (Planner{}).Build(p, op, args, contracts.ExecutionOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if b.ResolvedPath != "/books/abc%20%3F%23" || b.Public.URL != op.Origin+b.ResolvedPath || b.Public.NetworkRequestsMade != 0 || b.Public.AuthEnvHint != "GITHUB_TOKEN" || b.Public.AuthRequired || b.Public.PageLimit != 1 || len(b.Public.DataDisclosure) != 1 {
		t.Fatalf("bad plan: %+v", b.Public)
	}
	if b.QueryParams["count"][0] != "3" || b.EffectiveArgs["lang"] != "en" || !slices.Equal(b.QueryParams["tags"], []string{"one", "two"}) || b.QueryParams["archived"][0] != "false" {
		t.Fatal("incorrect argument rendering")
	}
	if _, ok := args["lang"]; ok {
		t.Fatal("mutated caller arguments")
	}
	for k, v := range map[string]any{"unknown": true, "lang": "fr", "count": 1.2, "ratio": "0.25", "tags": "one", "meta": []any{}, "archived": 0, "title": nil} {
		_, err := (Planner{}).Build(p, op, map[string]any{"title": "abc", k: v}, contracts.ExecutionOptions{})
		if err == nil {
			t.Errorf("accepted invalid %s", k)
		}
	}
	if _, err := (Planner{}).Build(p, op, nil, contracts.ExecutionOptions{}); err == nil {
		t.Fatal("missing required argument")
	}
}

func TestPathAndOrigin(t *testing.T) {
	p, op := fixture()
	for _, s := range []string{"", ".", "..", "a/b", "a\\b", "a\x00", "\n", "\u007f", "\u0085"} {
		if _, err := (Planner{}).Build(p, op, map[string]any{"title": s}, contracts.ExecutionOptions{}); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	for _, origin := range []string{
		"https://other.example.org", "http://api.example.org", "https://user@api.example.org", "https://api.example.org/",
		"https://api.example.org:65536", "https://api.example.org#", "https://api.example.org?", "https://invalid_host", "https://api.example.org:",
		"https://[::1]", "https://localhost", "https://LOCALHOST:443", "https://127.0.0.1", "https://127.1.2.3:8443",
	} {
		op.Origin = origin
		if origin != "https://other.example.org" {
			p.AllowedOrigins = []string{origin}
		}
		if _, err := (Planner{}).Build(p, op, map[string]any{"title": "abc"}, contracts.ExecutionOptions{}); err == nil {
			t.Errorf("accepted %q", origin)
		}
	}
}

func TestPrivateWireData(t *testing.T) {
	p, op := fixture()
	op.Params[0].Sensitive = true
	args := map[string]any{"title": "private title"}
	for _, in := range []string{"query"} {
		op.Params = append(op.Params, contracts.ParamSpec{Name: in, In: in, Type: "string", Sensitive: true})
		args[in] = "private " + in
	}
	b, err := (Planner{}).Build(p, op, args, contracts.ExecutionOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil || strings.Contains(string(raw), "private") || strings.Count(string(raw), Redacted) < 2 {
		t.Fatalf("unsafe plan preview: %s", raw)
	}
	if b.QueryParams["query"][0] != "private query" || b.ResolvedPath != "/books/private%20title" || len(b.SensitiveValues()) != 2 {
		t.Fatal("wire data lost")
	}
	req := b.Request()
	if !strings.Contains(req.URL, "query=private+query") || !strings.Contains(req.URL, "/books/private%20title") {
		t.Fatalf("request URL %s", req.URL)
	}
}

func TestReadOnlyAndPages(t *testing.T) {
	p, op := fixture()
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "get", ""} {
		bad := op
		bad.Method = method
		if _, err := (Planner{}).Build(p, bad, map[string]any{"title": "abc"}, contracts.ExecutionOptions{}); err == nil {
			t.Errorf("accepted method %q", method)
		}
	}
	notRO := op
	notRO.ReadOnly = false
	if _, err := (Planner{}).Build(p, notRO, map[string]any{"title": "abc"}, contracts.ExecutionOptions{}); err == nil {
		t.Error("accepted a non-read-only operation")
	}
	for _, in := range []string{"body", "header"} {
		bad := op
		bad.Params = append(slices.Clone(op.Params), contracts.ParamSpec{Name: "x", In: in, Type: "string"})
		if _, err := (Planner{}).Build(p, bad, map[string]any{"title": "abc", "x": "y"}, contracts.ExecutionOptions{}); err == nil {
			t.Errorf("accepted %s parameter", in)
		}
	}
	op.Pagination = &contracts.PaginationSpec{Style: contracts.PageStyle, ParamName: "page", MaxPagesDefault: 4}
	for _, tc := range []struct {
		opts  contracts.ExecutionOptions
		pages int
	}{{contracts.ExecutionOptions{}, 1}, {contracts.ExecutionOptions{AllPages: true}, 4}, {contracts.ExecutionOptions{AllPages: true, MaxPages: 3}, 3}} {
		b, err := (Planner{}).Build(p, op, map[string]any{"title": "abc"}, tc.opts)
		if err != nil || b.Public.PageLimit != tc.pages || PageLimit(op, tc.opts) != tc.pages {
			t.Fatalf("page limit %+v: %v", b, err)
		}
	}
	b, _ := (Planner{}).Build(p, op, map[string]any{"title": "abc"}, contracts.ExecutionOptions{})
	first, next := b.Request(), b.RequestWith(map[string]string{"page": "2"})
	u, _ := url.Parse(next.URL)
	if first.URL != "https://api.example.org/books/abc?lang=en" || u.Query().Get("page") != "2" || u.Query().Get("lang") != "en" ||
		next.Method != "GET" || next.Source != "books" || next.Header["Accept"] != "application/json" || b.QueryParams["page"] != nil {
		t.Fatalf("requests %+v %+v", first, next)
	}
	next.Header["Accept"] = "mutated"
	if b.Headers["Accept"] != "application/json" {
		t.Fatal("RequestWith must copy headers")
	}
	if _, hasAuth := next.Header["Authorization"]; hasAuth {
		t.Fatal("planner must never add credentials")
	}
}
