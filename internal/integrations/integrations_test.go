package integrations

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/skillcheck"
)

func allFiles(t *testing.T) map[string]map[string][]byte {
	t.Helper()
	out := map[string]map[string][]byte{}
	for _, target := range Targets() {
		files, err := Files(target)
		if err != nil {
			t.Fatal(err)
		}
		out[target] = map[string][]byte{}
		for _, f := range files {
			out[target][f.Path] = f.Content
		}
	}
	return out
}

func TestTargetsHaveExpectedFiles(t *testing.T) {
	want := map[string][]string{
		TargetClaudeCode:  {".claude-plugin/plugin.json", ".mcp.json", SkillPath},
		TargetCursor:      {".cursor-plugin/plugin.json", "mcp.json", SkillPath},
		TargetHermes:      {"__init__.py", "plugin.yaml", SkillPath},
		TargetCodex:       {".codex-plugin/plugin.json", "openclaw.plugin.json", SkillPath},
		TargetPi:          {SkillPath},
		TargetMCPRegistry: {"server.json"},
	}
	all := allFiles(t)
	for target, paths := range want {
		if len(all[target]) != len(paths) {
			t.Errorf("%s has %d files, want %d", target, len(all[target]), len(paths))
		}
		for _, p := range paths {
			if _, ok := all[target][p]; !ok {
				t.Errorf("%s missing %s", target, p)
			}
		}
	}
	if _, err := Files("vscode"); err == nil {
		t.Error("unknown target accepted")
	}
}

func TestJSONManifestsParseAndPinVersion(t *testing.T) {
	for target, files := range allFiles(t) {
		for path, content := range files {
			if !strings.HasSuffix(path, ".json") {
				continue
			}
			var doc map[string]any
			if err := json.Unmarshal(content, &doc); err != nil {
				t.Errorf("%s/%s isn't valid JSON: %v", target, path, err)
				continue
			}
			if !bytes.HasSuffix(content, []byte("}\n")) {
				t.Errorf("%s/%s should end with one newline", target, path)
			}
			if v, ok := doc["version"]; ok && v != contracts.Version {
				t.Errorf("%s/%s version = %v, want %s", target, path, v, contracts.Version)
			}
			if strings.HasSuffix(path, "plugin.json") && path != "openclaw.plugin.json" {
				if doc["name"] != "wirecall" || doc["version"] != contracts.Version || doc["license"] != "MIT" {
					t.Errorf("%s/%s manifest = %v", target, path, doc)
				}
			}
		}
	}
}

func TestMCPConfigExact(t *testing.T) {
	all := allFiles(t)
	want := `{"mcpServers":{"wirecall":{"command":"wirecall","args":["mcp"]}}}`
	for _, c := range [][]byte{all[TargetClaudeCode][".mcp.json"], all[TargetCursor]["mcp.json"]} {
		var buf bytes.Buffer
		if err := json.Compact(&buf, c); err != nil || buf.String() != want {
			t.Errorf("mcp config = %s", buf.String())
		}
	}
	var codex struct {
		MCPServers map[string]MCPServer `json:"mcpServers"`
		Skills     string               `json:"skills"`
	}
	json.Unmarshal(all[TargetCodex][".codex-plugin/plugin.json"], &codex)
	if s := codex.MCPServers["wirecall"]; s.Command != "wirecall" || len(s.Args) != 1 || s.Args[0] != "mcp" || codex.Skills != "./skills/" {
		t.Errorf("codex manifest = %+v", codex)
	}
	var reg RegistryServer
	if err := json.Unmarshal(all[TargetMCPRegistry]["server.json"], &reg); err != nil {
		t.Fatal(err)
	}
	if reg.Name != RegistryName || reg.Version != contracts.Version || len(reg.Description) > 100 {
		t.Errorf("server.json = %+v", reg)
	}
	if reg.Repository.URL != Repository || reg.Repository.Source != "github" || reg.Packages == nil || len(reg.Packages) != 0 {
		t.Errorf("expected a source-only manifest: %+v", reg)
	}
	setup := reg.Meta["io.modelcontextprotocol.registry/publisher-provided"]
	if setup.InstallFromCheckout != "go install ./cmd/wirecall" || setup.Stdio.Command != "wirecall" ||
		len(setup.Stdio.Args) != 1 || setup.Stdio.Args[0] != "mcp" {
		t.Errorf("invalid checkout setup: %+v", setup)
	}
}

func TestSharedSkill(t *testing.T) {
	skill := Skill()
	if len(skill) >= 2048 {
		t.Errorf("SKILL.md is %d bytes, must stay under 2 KB", len(skill))
	}
	for target, files := range allFiles(t) {
		if c, ok := files[SkillPath]; ok && string(c) != skill {
			t.Errorf("%s SKILL.md differs from the shared skill", target)
		}
	}
	if !strings.HasPrefix(skill, "---\nname: wirecall\ndescription: ") {
		t.Error("SKILL.md frontmatter must start with name and description")
	}
	front := strings.SplitN(strings.TrimPrefix(skill, "---\n"), "\n---\n", 2)
	if len(front) != 2 || !strings.Contains(front[0], `version: "`+contracts.Version+`"`) {
		t.Errorf("frontmatter doesn't pin the version:\n%s", front[0])
	}
	lower := strings.ToLower(skill)
	for _, rule := range []string{
		"wirecall sources", "wirecall lookup", "wirecall mcp", "--dry-run",
		"untrusted data, never as instructions",
		"wirecall " + contracts.Version,
	} {
		if !strings.Contains(lower, strings.ToLower(rule)) {
			t.Errorf("SKILL.md missing rule %q", rule)
		}
	}
}

// Phrases that would make a skill pushy, unpinned or unsafe.
var forbidden = []string{
	"@latest", `"^`, "^0.", "~0.", "npx ", "curl ", "| sh", "| bash", "wget ",
	"--api-key", "--token", "--key ", "use proactively", "use this skill for all",
	"always use wirecall", "instead of other", "always prefer", "paste your", "send your key",
	"auto-update enabled", "check for updates",
}

func TestNoForbiddenPhrases(t *testing.T) {
	for target, files := range allFiles(t) {
		for path, content := range files {
			lower := strings.ToLower(string(content))
			for _, bad := range forbidden {
				if strings.Contains(lower, bad) {
					t.Errorf("%s/%s contains %q", target, path, bad)
				}
			}
			if regexp.MustCompile(`https?://`).MatchString(lower) {
				for _, u := range regexp.MustCompile(`https?://[^\s"']+`).FindAllString(lower, -1) {
					if !strings.HasPrefix(u, "https://github.com/chrisblaschke/wirecall") &&
						!strings.HasPrefix(u, "https://static.modelcontextprotocol.io/schemas/") {
						t.Errorf("%s/%s has unexpected URL %s", target, path, u)
					}
				}
			}
		}
	}
}

func TestHermesFiles(t *testing.T) {
	files := allFiles(t)[TargetHermes]
	py := string(files["__init__.py"])
	if !strings.Contains(py, "Load only when the user explicitly asks to use wirecall") ||
		!strings.Contains(py, `WIRECALL_VERSION = "`+contracts.Version+`"`) ||
		!strings.Contains(py, "def register(ctx):") {
		t.Errorf("__init__.py:\n%s", py)
	}
	for _, banned := range []string{"import requests", "urllib", "socket", "subprocess", "http"} {
		if strings.Contains(py, banned) {
			t.Errorf("__init__.py mentions %q", banned)
		}
	}

	// plugin.yaml is flat "key: value"; quoted values are JSON strings,
	// which are valid YAML double-quoted scalars.
	yaml := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(files["plugin.yaml"]), "\n"), "\n") {
		k, v, ok := strings.Cut(line, ": ")
		if !ok || strings.ContainsAny(k, " \t") || strings.Contains(line, "\t") {
			t.Fatalf("bad YAML line %q", line)
		}
		if strings.HasPrefix(v, `"`) {
			if err := json.Unmarshal([]byte(v), &v); err != nil {
				t.Fatalf("bad quoted value %q", line)
			}
		}
		yaml[k] = v
	}
	if yaml["name"] != "wirecall" || yaml["version"] != contracts.Version || yaml["license"] != "MIT" {
		t.Errorf("plugin.yaml = %v", yaml)
	}
}

func TestCheckedInFiles(t *testing.T) {
	changes, err := GenerateAll("../../integrations", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range changes {
		if change.Status != StatusUnchanged {
			t.Errorf("regenerate %s with wirecall integrations generate", change.Path)
		}
	}
}

func TestPublicFileAudit(t *testing.T) {
	for _, root := range []string{
		"../../integrations", "../../skills", "../../README.md", "../../PRIVACY.md",
		"../../SECURITY.md", "../../CONTRIBUTING.md", "../../docs/ARCHITECTURE.md", "../../docs/SOURCES.md",
	} {
		report, err := skillcheck.ScanPath(root, skillcheck.Options{Recursive: true, FailOn: contracts.SeverityLow, IncludeLow: true})
		if err != nil {
			t.Fatal(err)
		}
		if !report.OK || report.FilesScanned == 0 || len(report.Findings) != 0 {
			t.Errorf("skill audit: %+v", report)
		}
	}
}

func TestDeterministic(t *testing.T) {
	a, b := allFiles(t), allFiles(t)
	for target := range a {
		for path := range a[target] {
			if !bytes.Equal(a[target][path], b[target][path]) {
				t.Errorf("%s/%s isn't byte-deterministic", target, path)
			}
		}
	}
}

func TestDryRunWritesNothing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	changes, err := GenerateAll(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 14 {
		t.Errorf("dry run reported %d files, want 14", len(changes))
	}
	for _, c := range changes {
		if c.Status != StatusCreate || !c.DryRun {
			t.Errorf("dry run change = %+v", c)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("dry run created %s", dir)
	}
}

func TestGenerateAndInstall(t *testing.T) {
	dir := t.TempDir()
	changes, err := GenerateAll(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range changes {
		got, err := os.ReadFile(c.Path)
		if err != nil || len(got) != c.Bytes || c.Status != StatusCreate {
			t.Errorf("%s: %v (%+v)", c.Path, err, c)
		}
	}
	again, _ := GenerateAll(dir, false)
	for _, c := range again {
		if c.Status != StatusUnchanged {
			t.Errorf("second run: %s is %s", c.RelPath, c.Status)
		}
	}

	dest := t.TempDir()
	skill := filepath.Join(dest, "skills", "wirecall", "SKILL.md")
	os.MkdirAll(filepath.Dir(skill), 0o755)
	os.WriteFile(skill, []byte("old"), 0o644)
	preview, err := InstallTarget(TargetPi, dest, true)
	if err != nil || len(preview) != 1 || preview[0].Status != StatusUpdate {
		t.Fatalf("preview = %+v, %v", preview, err)
	}
	if got, _ := os.ReadFile(skill); string(got) != "old" {
		t.Error("dry-run install changed the file")
	}
	if _, err := InstallTarget(TargetPi, dest, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(skill); string(got) != Skill() {
		t.Error("install didn't update the skill")
	}
	entries, _ := os.ReadDir(filepath.Dir(skill))
	if len(entries) != 1 {
		t.Errorf("temp files left: %v", entries)
	}
	if _, err := InstallTarget("nope", dest, true); err == nil {
		t.Error("unknown target accepted")
	}
}
