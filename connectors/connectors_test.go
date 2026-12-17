package connectors_test

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chrisblaschke/wirecall/connectors"
	"github.com/chrisblaschke/wirecall/internal/catalog"
	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/plan"
)

func TestEmbeddedCatalog(t *testing.T) {
	// The runtime loader also enforces exact field casing, required booleans,
	// unique keys, and strict HTTPS host and port syntax on every origin.
	c, err := catalog.LoadFS(connectors.FS)
	if err != nil {
		t.Fatal(err)
	}
	stats := c.Stats()
	t.Logf("%d providers, %d operations, %d keyless", stats.Providers, stats.Operations, stats.Keyless)
	if stats.Providers < 13 || stats.Operations < 51 {
		t.Errorf("catalog too small: %+v", stats)
	}

	seen := make(map[string]string)
	files, err := fs.Glob(connectors.FS, "providers/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != stats.Providers {
		t.Fatalf("loaded %d providers from %d files", stats.Providers, len(files))
	}
	for _, file := range files {
		t.Run(file, func(t *testing.T) {
			data, err := connectors.FS.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			var p contracts.ProviderSpec
			if err := dec.Decode(&p); err != nil {
				t.Fatal(err)
			}
			if err := dec.Decode(new(any)); err != io.EOF {
				t.Fatal("expected exactly one JSON document")
			}
			if err := p.Validate(); err != nil {
				t.Fatal(err)
			}
			if file != "providers/"+p.ID+".json" || strings.TrimSpace(p.Description) == "" || strings.TrimSpace(p.Category) == "" || !httpsURL(p.DocsURL) {
				t.Error("missing provider metadata or mismatched file name")
			}
			if _, err := time.Parse(time.DateOnly, p.VerifiedDate); err != nil {
				t.Errorf("verified_date: %v", err)
			}
			for _, origin := range p.AllowedOrigins {
				u, err := url.Parse(origin)
				if err != nil || !httpsURL(origin) || origin != "https://"+u.Host || strings.Contains(origin, "*") {
					t.Errorf("invalid HTTPS origin %q", origin)
				}
			}
			for _, op := range p.Operations {
				if prev, ok := seen[op.ID]; ok {
					t.Errorf("%s already defined in %s", op.ID, prev)
				}
				seen[op.ID] = file
				checkOperation(t, p, op)
			}
		})
	}
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

var (
	operationID = regexp.MustCompile(`^[a-z][a-z0-9-]*\.[a-z][a-z0-9_]*$`)
	placeholder = regexp.MustCompile(`\{([^{}]+)\}`)
	emailDomain = regexp.MustCompile(`(?i)@([a-z0-9.-]+\.[a-z]{2,})`)
	phone       = regexp.MustCompile(`(?:\+[1-9][0-9 .()-]{7,}[0-9]|\b[2-9][0-9]{2}\)?[-. ]?[0-9]{3}[-. ]?[0-9]{4}\b)`)
)

func checkOperation(t *testing.T, p contracts.ProviderSpec, op contracts.OperationSpec) {
	t.Helper()
	if !operationID.MatchString(op.ID) || op.ID != p.ID+"."+op.Name {
		t.Errorf("invalid operation ID %q", op.ID)
	}
	pathParams := map[string]bool{}
	for _, param := range op.Params {
		if param.In == "path" && param.Required {
			pathParams[param.Name] = true
		}
	}
	for _, match := range placeholder.FindAllStringSubmatch(op.Path, -1) {
		if !pathParams[match[1]] {
			t.Errorf("%s: missing required path parameter %q", op.ID, match[1])
		}
	}
	if len(op.Privacy.DataSent) == 0 || strings.TrimSpace(strings.Join(op.Privacy.DataSent, "")) == "" {
		t.Errorf("%s: missing data disclosure", op.ID)
	}
	// Every catalog operation is a free, read-only GET or HEAD.
	if !op.ReadOnly || !contracts.ReadMethod(op.Method) {
		t.Errorf("%s: must be read_only GET or HEAD", op.ID)
	}
	if len(op.Examples) == 0 {
		t.Errorf("%s: no examples", op.ID)
	}
	for _, ex := range op.Examples {
		checkExample(t, p, op, ex)
	}
}

func checkExample(t *testing.T, p contracts.ProviderSpec, op contracts.OperationSpec, ex contracts.ExampleSpec) {
	t.Helper()
	data, err := json.Marshal(ex)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(bytes.ToLower(data), []byte("linkedin.com")) || phone.Match(data) {
		t.Errorf("%s: possible personal contact information", op.ID)
	}
	for _, match := range emailDomain.FindAllSubmatch(data, -1) {
		if !strings.EqualFold(string(match[1]), "example.com") {
			t.Errorf("%s: use reserved example.com addresses", op.ID)
		}
	}
	// Only accept a single shell-quoted JSON object. Never execute the
	// example, even when testing commands that can send mail or start jobs.
	cmd := "wirecall api run " + op.ID
	if len(ex.Args) == 0 {
		if ex.CLI != cmd {
			t.Errorf("%s: unexpected CLI arguments", op.ID)
		}
	} else {
		raw, prefix := strings.CutPrefix(ex.CLI, cmd+" -i '")
		raw, suffix := strings.CutSuffix(raw, "'")
		var args map[string]any
		if !prefix || !suffix || strings.Contains(raw, "'") || json.Unmarshal([]byte(raw), &args) != nil || !reflect.DeepEqual(args, ex.Args) {
			t.Errorf("%s: CLI does not supply the documented arguments", op.ID)
		}
	}
	built, err := (plan.Planner{}).Build(p, op, ex.Args, contracts.ExecutionOptions{})
	if err != nil {
		t.Errorf("%s: cannot plan example: %v", op.ID, err)
		return
	}
	if p.ID == "sec-edgar" {
		if !built.Public.AuthRequired || built.Public.AuthType != "user_agent" || built.Public.AuthEnvHint != "SEC_EDGAR_USER_AGENT" {
			t.Errorf("%s: missing explicit SEC contact requirement", op.ID)
		}
	} else if built.Public.AuthRequired {
		t.Errorf("%s: free operations must run without an account or key", op.ID)
	}
	req := built.Request()
	for k := range req.Header {
		if strings.EqualFold(k, "Authorization") {
			t.Errorf("%s: planner added a credential", op.ID)
		}
	}
}

func TestScopedPaths(t *testing.T) {
	c, err := catalog.LoadFS(connectors.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ id, param, value string }{
		{"npm.package", "package", "@types/node"}, {"npm.downloads", "package", "@types/node"},
		{"wikipedia.summary", "title", "AC/DC"}, {"wikipedia.page_html", "title", "AC/DC"},
	} {
		op, _ := c.Operation(tc.id)
		p, _ := c.Provider(op.ProviderID)
		args := op.Examples[0].Args
		args[tc.param] = tc.value
		b, err := (plan.Planner{}).Build(p, op, args, contracts.ExecutionOptions{})
		if err != nil || !strings.Contains(b.ResolvedPath, strings.ReplaceAll(tc.value, "/", "%2F")) {
			t.Errorf("%s: missing escaped segment: %v", tc.id, err)
		}
		for _, bad := range []string{"", ".", "..", "../etc/passwd", "a/../b", "a/./b", "a\\b", "a/\n"} {
			args[tc.param] = bad
			if _, err := (plan.Planner{}).Build(p, op, args, contracts.ExecutionOptions{}); err == nil {
				t.Errorf("%s accepted %q", tc.id, bad)
			}
		}
	}
}
