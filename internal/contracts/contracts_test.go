package contracts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestProviderValidate(t *testing.T) {
	base := func() ProviderSpec {
		return ProviderSpec{ID: "books", Auth: AuthSpec{Type: AuthNone}, AllowedOrigins: []string{"https://example.org", "https://api.example.org:443"}}
	}
	op := func(mut func(*OperationSpec)) OperationSpec {
		o := OperationSpec{ID: "books.list", ProviderID: "books", Origin: "https://api.example.org:443", Method: "GET", ReadOnly: true}
		if mut != nil {
			mut(&o)
		}
		return o
	}
	for name, tc := range map[string]struct {
		op    OperationSpec
		auth  AuthSpec
		valid bool
	}{
		"ok":               {op(nil), AuthSpec{Type: AuthNone}, true},
		"head":             {op(func(o *OperationSpec) { o.Method = "HEAD" }), AuthSpec{Type: AuthNone}, true},
		"other provider":   {op(func(o *OperationSpec) { o.ProviderID = "other" }), AuthSpec{Type: AuthNone}, false},
		"port mismatch":    {op(func(o *OperationSpec) { o.Origin = "https://api.example.org" }), AuthSpec{Type: AuthNone}, false},
		"suffix origin":    {op(func(o *OperationSpec) { o.Origin = "https://example.org.invalid" }), AuthSpec{Type: AuthNone}, false},
		"post":             {op(func(o *OperationSpec) { o.Method = "POST" }), AuthSpec{Type: AuthNone}, false},
		"lowercase get":    {op(func(o *OperationSpec) { o.Method = "get" }), AuthSpec{Type: AuthNone}, false},
		"not read only":    {op(func(o *OperationSpec) { o.ReadOnly = false }), AuthSpec{Type: AuthNone}, false},
		"github bearer":    {op(nil), AuthSpec{Type: AuthBearer, EnvVar: EnvGitHubToken, Optional: true}, true},
		"required bearer":  {op(nil), AuthSpec{Type: AuthBearer, EnvVar: EnvGitHubToken}, false},
		"other bearer var": {op(nil), AuthSpec{Type: AuthBearer, EnvVar: "OPENAI_API_KEY", Optional: true}, false},
		"sec ua":           {op(nil), AuthSpec{Type: AuthUserAgent, EnvVar: EnvSECUserAgent}, true},
		"other ua var":     {op(nil), AuthSpec{Type: AuthUserAgent, EnvVar: "HOME"}, false},
		"paid header":      {op(nil), AuthSpec{Type: "header", EnvVar: "X"}, false},
		"paid query":       {op(nil), AuthSpec{Type: "query", EnvVar: "X"}, false},
		"basic":            {op(nil), AuthSpec{Type: "basic"}, false},
		"none with var":    {op(nil), AuthSpec{Type: AuthNone, EnvVar: EnvGitHubToken}, false},
	} {
		p := base()
		p.Auth = tc.auth
		p.Operations = []OperationSpec{tc.op}
		if err := p.Validate(); (err == nil) != tc.valid {
			t.Errorf("%s: %v (want valid %t)", name, err, tc.valid)
		}
	}
}

func TestValidFixedOrigin(t *testing.T) {
	for o, want := range map[string]bool{
		"https://www.linkedin.com":     true,
		"https://*.myworkdayjobs.com":  true,
		"https://*.com":                false,
		"https://*":                    false,
		"http://www.linkedin.com":      false,
		"https://www.linkedin.com/":    false,
		"https://www.linkedin.com:443": false,
		"https://WWW.linkedin.com":     false,
		"https://user@host.example":    false,
		"https://localhost":            false,
		"https://-bad.example":         false,
		"https://a.*.example":          false,
		"https://bad_host.example":     false,
		"https://127.0.0.1":            true, // numeric hosts are rejected by transport, not here
	} {
		if got := ValidFixedOrigin(o); got != want {
			t.Errorf("%q: got %t want %t", o, got, want)
		}
	}
}

func validSpec() EngineSpec {
	return EngineSpec{
		Path: []string{"web", "scrape"}, Summary: "Read pages", ItemType: ItemPage, MaxRequests: 10,
		DefaultLimit: 1, MaxLimit: 10,
		Args:     []ArgSpec{{Name: "url", Kind: ArgString, Positional: true, Variadic: true, Target: TargetURL, MCPName: "urls"}, {Name: "max-chars", Kind: ArgInt}},
		Sources:  []SourceSpec{{ID: "rewrite.github", Origins: []string{"https://raw.githubusercontent.com"}, Sends: []string{"the file path"}}},
		Directed: DirectedSpec{Scope: ScopeSameSite},
		MCP:      &MCPSpec{Tool: "web_scrape", Description: "Read pages", ReadOnly: true, OpenWorld: true},
		Examples: []Example{{Title: "Read", CLI: "wirecall web scrape https://go.dev"}},
	}
}

func TestEngineSpecValidate(t *testing.T) {
	if err := validSpec().Validate(); err != nil {
		t.Fatal(err)
	}
	if s := validSpec(); s.Name() != "web scrape" || s.Args[1].MCPProperty() != "max_chars" || s.Args[0].MCPProperty() != "urls" {
		t.Fatal("naming helpers")
	}
	for name, mut := range map[string]func(*EngineSpec){
		"no path":       func(s *EngineSpec) { s.Path = nil },
		"empty segment": func(s *EngineSpec) { s.Path = []string{"web", ""} },
		"no summary":    func(s *EngineSpec) { s.Summary = " " },
		"neg max req":   func(s *EngineSpec) { s.MaxRequests = -1 },
		"limits":        func(s *EngineSpec) { s.DefaultLimit = 20 },
		"no example":    func(s *EngineSpec) { s.Examples = nil },
		"dup arg":       func(s *EngineSpec) { s.Args = append(s.Args, ArgSpec{Name: "url"}) },
		"snake arg":     func(s *EngineSpec) { s.Args[1].Name = "max_chars" },
		"empty enum":    func(s *EngineSpec) { s.Args[1].Kind = ArgEnum },
		"bad origin":    func(s *EngineSpec) { s.Sources[0].Origins = []string{"http://x.example"} },
		"no sends":      func(s *EngineSpec) { s.Sources[0].Sends = nil },
		"mcp no desc":   func(s *EngineSpec) { s.MCP.Description = "" },
	} {
		s := validSpec()
		s.Sources = []SourceSpec{s.Sources[0]}
		s.Args = append([]ArgSpec(nil), s.Args...)
		mcp := *s.MCP
		s.MCP = &mcp
		mut(&s)
		if s.Validate() == nil {
			t.Errorf("%s: accepted invalid spec", name)
		}
	}
}

func TestInputAccessors(t *testing.T) {
	in := Input{Args: map[string]any{
		"s": "x", "i": 3, "f": float64(4), "si": "5", "b": true, "l": []string{"a", "b"}, "la": []any{"c", 1},
		"one": "solo", "d": 2 * time.Hour, "ds": "90m", "kv": map[string]any{"k": "v", "n": 1},
	}}
	if in.String("s") != "x" || in.String("i") != "" || in.Int("i", 0) != 3 || in.Int("f", 0) != 4 || in.Int("si", 0) != 5 || in.Int("missing", 9) != 9 {
		t.Fatal("scalars")
	}
	if !in.Bool("b", false) || !in.Bool("missing", true) {
		t.Fatal("bool")
	}
	if got := in.List("l"); len(got) != 2 || in.List("la")[0] != "c" || len(in.List("la")) != 1 || in.List("one")[0] != "solo" || in.List("missing") != nil {
		t.Fatal("list")
	}
	if in.Duration("d", 0) != 2*time.Hour || in.Duration("ds", 0) != 90*time.Minute || in.Duration("x", time.Second) != time.Second {
		t.Fatal("duration")
	}
	if kv := in.KV("kv"); kv["k"] != "v" || len(kv) != 1 {
		t.Fatal("kv")
	}
	src := SourceSpec{ID: "index.ddg", Default: true, Index: true}
	if !in.UseSource(src) || (Input{NoIndex: true}).UseSource(src) || (Input{Sources: []string{"other"}}).UseSource(src) || !(Input{Sources: []string{"index.ddg"}}).UseSource(SourceSpec{ID: "index.ddg"}) {
		t.Fatal("UseSource")
	}
}

func TestErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
		exit int
	}{
		{&NetError{Kind: ErrBlocked}, CodePolicy, ExitPolicy},
		{&NetError{Kind: ErrScope}, CodePolicy, ExitPolicy},
		{fmt.Errorf("wrap: %w", &NetError{Kind: ErrRateLimited, Status: 999, RetryAfter: 30}), CodeUpstreamRefused, ExitUpstreamRefused},
		{&NetError{Kind: ErrChallenge}, CodeUpstreamRefused, ExitUpstreamRefused},
		{&NetError{Kind: ErrWalled}, CodeUpstreamRefused, ExitUpstreamRefused},
		{&NetError{Kind: ErrTimeout}, CodeTimeout, ExitRuntime},
		{&NetError{Kind: ErrUnreachable}, CodeRuntime, ExitRuntime},
		{context.DeadlineExceeded, CodeTimeout, ExitRuntime},
		{errors.New("boom"), CodeRuntime, ExitRuntime},
		{ConfigError("set SEC_EDGAR_USER_AGENT", "export it"), CodeConfig, ExitConfig},
		{NotFoundError("no such profile"), CodeNotFound, ExitNotFound},
	} {
		d := ErrorFrom(tc.err)
		if d.Code != tc.code || d.ExitCode != tc.exit {
			t.Errorf("%v: got %s/%d", tc.err, d.Code, d.ExitCode)
		}
	}
	if d := ErrorFrom(&NetError{Kind: ErrRateLimited, Status: 429, RetryAfter: 30}); d.RetryAfterSeconds != 30 || d.StatusCode != 429 || d.NextAction == "" {
		t.Fatal("retry guidance lost")
	}
	if ErrorFrom(nil) != nil {
		t.Fatal("nil error")
	}
}

func TestSourceFailuresKeepPartialEvidence(t *testing.T) {
	req := HTTPRequest{Source: "index", URL: "https://example.org/query?q=private"}
	blocked := fmt.Errorf("index: %w", &NetError{Kind: ErrRateLimited, Status: 429, Msg: "try later"})
	failed := errors.New("unavailable")
	for _, tc := range []struct {
		count int
		err   error
		want  string
	}{
		{0, nil, SourceEmpty},
		{2, nil, SourceOK},
		{1, failed, SourceFailed},
		{1, blocked, SourceBlocked},
		{0, PolicyError("scope"), SourceBlocked},
	} {
		status := req.Status(tc.count, tc.err)
		if status.Status != tc.want || status.Items != tc.count || status.ID != req.Source || status.Origin != "https://example.org" {
			t.Errorf("status for %d items, %v: %+v", tc.count, tc.err, status)
		}
	}
	if status := (HTTPRequest{Source: "x", URL: ""}).Status(0, nil); status.Origin != "" {
		t.Fatalf("empty URL must not set bogus origin, got %+v", status)
	}
	r := NewResult("search")
	if last := r.WarnErrors(nil, blocked, nil, failed, nil); last != failed || !r.OK || !r.Partial || strings.Join(r.Warnings, ";") != blocked.Error()+";"+failed.Error() {
		t.Fatal("warning order or partial status lost", r, last)
	}
}

func TestResultEnvelope(t *testing.T) {
	r := NewResult("linkedin profile")
	r.Add(Person{Name: "Ada"})
	r.Warn("direct fetch refused, used index", true)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"schema_version":"2.0"`, `"command":"linkedin profile"`, `"count":1`, `"partial":true`, `"error":null`, `"network":{"http":0`, `"evidence":null`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("missing %s in %s", want, data)
		}
	}
	if r.ExitCode() != ExitOK {
		t.Fatal("partial results exit 0")
	}
	r.Fail(&NetError{Kind: ErrRateLimited})
	if r.OK || r.ExitCode() != ExitUpstreamRefused || r.Count != 1 {
		t.Fatal("Fail must keep items and set the exit code")
	}
	empty, _ := json.Marshal(NewResult("x"))
	if !strings.Contains(string(empty), `"items":[]`) || !strings.Contains(string(empty), `"warnings":[]`) {
		t.Fatalf("empty slices must encode as []: %s", empty)
	}
}

func TestPrivateWireFields(t *testing.T) {
	data, _ := json.Marshal(HTTPRequest{URL: "https://example.org", Header: map[string]string{"X": "secret"}, Body: []byte("secret")})
	resp, _ := json.Marshal(HTTPResponse{Header: map[string][]string{"Set-Cookie": {"secret"}}, Body: []byte("secret")})
	if strings.Contains(string(data)+string(resp), "secret") {
		t.Fatal("headers and bodies must not serialize")
	}
	r := &HTTPResponse{Header: map[string][]string{"Content-Type": {"text/html"}}}
	if r.Get("content-type") != "text/html" || (*HTTPResponse)(nil).Get("x") != "" {
		t.Fatal("Get")
	}
}
