package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLoad(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", " ghp_secretvalue ")
	t.Setenv("SEC_EDGAR_USER_AGENT", "Acme Research ops@example.com")
	t.Setenv("WIRECALL_SEARCH_URL", "ax0s+http://127.0.0.1:8890/")
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("OPENAI_API_KEY", "must-not-be-read")
	e, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if e.GitHubToken != "ghp_secretvalue" || e.SECUserAgent != "Acme Research ops@example.com" || !e.NoColor || e.Term != "xterm-256color" || e.Color() {
		t.Fatalf("unexpected env %+v", e)
	}
	if e.Search == nil || e.Search.Kind != SearchAx0s || e.Search.Origin != "http://127.0.0.1:8890" || e.Search.BasePath != "" || e.Search.URL("/v1/search") != "http://127.0.0.1:8890/v1/search" {
		t.Fatalf("search backend %+v", e.Search)
	}
	data, _ := json.Marshal(e)
	if strings.Contains(string(data), "secret") || strings.Contains(e.String(), "secret") || !strings.Contains(e.String(), "GITHUB_TOKEN=set") {
		t.Fatalf("token leaked: %s / %s", data, e)
	}
}

func TestLoadEmptyAndInvalid(t *testing.T) {
	for _, k := range []string{"GITHUB_TOKEN", "SEC_EDGAR_USER_AGENT", "WIRECALL_SEARCH_URL", "NO_COLOR", "TERM"} {
		t.Setenv(k, "")
	}
	e, err := Load()
	if err != nil || e.Search != nil || e.NoColor || e.GitHubToken != "" || !e.Color() {
		t.Fatalf("empty env: %+v %v", e, err)
	}
	t.Setenv("TERM", "dumb")
	if e, _ := Load(); e.Color() {
		t.Fatal("TERM=dumb must disable color")
	}
	t.Setenv("WIRECALL_SEARCH_URL", "https://searx.example.org")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "WIRECALL_SEARCH_URL") {
		t.Fatalf("remote backend accepted: %v", err)
	}
	t.Setenv("WIRECALL_SEARCH_URL", "")
	t.Setenv("SEC_EDGAR_USER_AGENT", "a\r\nX-Injected: 1")
	if _, err := Load(); err == nil {
		t.Fatal("header injection accepted")
	}
}

func TestParseSearchURL(t *testing.T) {
	for raw, want := range map[string]SearchBackend{
		"searxng+http://127.0.0.1:8888":        {Kind: SearchSearXNG, Origin: "http://127.0.0.1:8888", Loopback: true},
		"http://127.0.0.1:8888":                {Kind: SearchSearXNG, Origin: "http://127.0.0.1:8888", Loopback: true},
		"SearXNG+http://LOCALHOST:8888/searx/": {Kind: SearchSearXNG, Origin: "http://localhost:8888", BasePath: "/searx", Loopback: true},
		"ax0s+http://[::1]:8890":               {Kind: SearchAx0s, Origin: "http://[::1]:8890", Loopback: true},
		"ax0s+https://127.8.9.10":              {Kind: SearchAx0s, Origin: "https://127.8.9.10", Loopback: true},
	} {
		got, err := ParseSearchURL(raw, false)
		if err != nil || *got != want {
			t.Errorf("%q: got %+v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{
		"", "127.0.0.1:8888", "ftp://127.0.0.1", "bing+http://127.0.0.1", "http://", "http://:8888",
		"http://user:pw@127.0.0.1:8888", "http://127.0.0.1:8888/?q=1", "http://127.0.0.1:8888/#x", "http://127.0.0.1:8888?",
		"http://127.0.0.1:0", "http://127.0.0.1:65536", "http://127.0.0.1:08888", "http://127.0.0.1:",
		"http://10.0.0.5:8888", "http://192.168.1.2", "http://169.254.169.254", "http://0.0.0.0:8888",
		"http://127.1", "http://2130706433", "http://0x7f.0.0.1", "http://127.000.000.001", "http://017.0.0.1",
		"http://localhost.evil.example", "http://[::ffff:127.0.0.1]", "http://searx.example.org",
		"http://127.0.0.1/a/../b",
	} {
		if b, err := ParseSearchURL(raw, false); err == nil {
			t.Errorf("accepted %q as %+v", raw, b)
		}
	}
	if _, err := ParseSearchURL("http://searx.example.org", true); err == nil {
		t.Error("remote plain http accepted")
	}
	if b, err := ParseSearchURL("https://searx.example.org", true); err != nil || b.Loopback {
		t.Errorf("remote https with allowRemote: %+v %v", b, err)
	}
}
