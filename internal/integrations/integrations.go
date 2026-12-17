// Package integrations generates the plugin and skill files that connect
// wirecall to agent tools. Every target is built from one SKILL.md and one
// MCP launch command, pinned to contracts.Version, so the files can't drift.
package integrations

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Project metadata shared by every manifest.
const (
	Name        = "wirecall"
	DisplayName = "wirecall"
	Description = "Free LinkedIn, people, email, company, web, social and SEO research. Local CLI and MCP server."
	Author      = "Chris Blaschke"
	License     = "MIT"
	Repository  = contracts.ProjectURL
	// RegistryName is the MCP Registry name for a GitHub-verified namespace.
	RegistryName = "io.github.chrisblaschke/wirecall"
)

// Keywords shared by plugin manifests.
var Keywords = []string{"cli", "mcp", "research", "linkedin", "web", "zero-telemetry"}

// Target names accepted by InstallTarget.
const (
	TargetClaudeCode  = "claude-code"
	TargetCursor      = "cursor"
	TargetHermes      = "hermes"
	TargetCodex       = "codex"
	TargetPi          = "pi"
	TargetMCPRegistry = "mcp-registry"
)

// Targets lists every supported target in a stable order.
func Targets() []string {
	return []string{TargetClaudeCode, TargetCursor, TargetHermes, TargetCodex, TargetPi, TargetMCPRegistry}
}

// File is one generated file. Path is slash-separated and relative.
type File struct {
	Path    string
	Content []byte
}

// Change statuses reported by FileChange.
const (
	StatusCreate    = "create"
	StatusUpdate    = "update"
	StatusUnchanged = "unchanged"
)

// FileChange reports what writing one file did, or would do in a dry run.
type FileChange struct {
	Target  string `json:"target"`
	Path    string `json:"path"`
	RelPath string `json:"rel_path"`
	Status  string `json:"status"`
	Bytes   int    `json:"bytes"`
	DryRun  bool   `json:"dry_run"`
}

// SkillPath is where every target places the shared skill.
const SkillPath = "skills/wirecall/SKILL.md"

// Files returns the exact, deterministic file set for target.
func Files(target string) ([]File, error) {
	skill := File{SkillPath, []byte(Skill())}
	var files []File
	switch target {
	case TargetClaudeCode:
		files = []File{
			{".claude-plugin/plugin.json", mustJSON(pluginManifest(nil))},
			{".mcp.json", mustJSON(mcpConfig())},
			skill,
		}
	case TargetCursor:
		m := pluginManifest(nil)
		m.DisplayName = DisplayName
		files = []File{
			{".cursor-plugin/plugin.json", mustJSON(m)},
			{"mcp.json", mustJSON(mcpConfig())},
			skill,
		}
	case TargetHermes:
		files = []File{
			{"plugin.yaml", []byte(hermesManifest())},
			{"__init__.py", []byte(hermesInit())},
			skill,
		}
	case TargetCodex:
		m := pluginManifest(mcpConfig().MCPServers)
		m.Skills = "./skills/"
		files = []File{
			{".codex-plugin/plugin.json", mustJSON(m)},
			{"openclaw.plugin.json", mustJSON(openClawManifest())},
			skill,
		}
	case TargetPi:
		files = []File{skill}
	case TargetMCPRegistry:
		files = []File{{"server.json", mustJSON(registryServer())}}
	default:
		return nil, fmt.Errorf("unknown integration target %q (want one of: %s)", target, strings.Join(Targets(), ", "))
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return files, nil
}

// mustJSON encodes with two-space indent, no HTML escaping and a final newline.
func mustJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err) // only static, encodable values reach here
	}
	return buf.Bytes()
}

// MCPServer launches wirecall's stdio MCP server from PATH.
type MCPServer struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// MCPConfig is the shared .mcp.json / mcp.json shape.
type MCPConfig struct {
	MCPServers map[string]MCPServer `json:"mcpServers"`
}

func mcpConfig() MCPConfig {
	return MCPConfig{MCPServers: map[string]MCPServer{Name: {Command: Name, Args: []string{"mcp"}}}}
}

type person struct {
	Name string `json:"name"`
}

// PluginManifest covers the shared fields of the Claude Code, Cursor and
// Codex plugin manifests.
type PluginManifest struct {
	Name        string               `json:"name"`
	DisplayName string               `json:"displayName,omitempty"`
	Version     string               `json:"version"`
	Description string               `json:"description"`
	Author      person               `json:"author"`
	Homepage    string               `json:"homepage"`
	Repository  string               `json:"repository"`
	License     string               `json:"license"`
	Keywords    []string             `json:"keywords"`
	Skills      string               `json:"skills,omitempty"`
	MCPServers  map[string]MCPServer `json:"mcpServers,omitempty"`
}

func pluginManifest(servers map[string]MCPServer) PluginManifest {
	return PluginManifest{
		Name: Name, Version: contracts.Version, Description: Description,
		Author: person{Author}, Homepage: Repository, Repository: Repository,
		License: License, Keywords: Keywords, MCPServers: servers,
	}
}

type openClaw struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Description  string         `json:"description"`
	Version      string         `json:"version"`
	Skills       []string       `json:"skills"`
	ConfigSchema map[string]any `json:"configSchema"`
}

func openClawManifest() openClaw {
	return openClaw{
		ID: Name, Name: DisplayName, Description: Description, Version: contracts.Version,
		Skills: []string{"./skills"},
		ConfigSchema: map[string]any{
			"type": "object", "additionalProperties": false, "properties": map[string]any{},
		},
	}
}

// yamlString quotes s as a YAML double-quoted scalar (a JSON string is one).
func yamlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func hermesManifest() string {
	return strings.Join([]string{
		"name: " + Name,
		"version: " + yamlString(contracts.Version),
		"description: " + yamlString(Description),
		"author: " + yamlString(Author),
		"license: " + License,
		"homepage: " + yamlString(Repository),
		"",
	}, "\n")
}

func hermesInit() string {
	return `"""wirecall skill for Hermes Agent (wirecall ` + contracts.Version + `, MIT License).

Load only when the user explicitly asks to use wirecall.

This plugin registers one bundled skill. It makes no network requests,
sends no telemetry and never updates itself.
"""

from pathlib import Path

WIRECALL_VERSION = "` + contracts.Version + `"
_SKILL = Path(__file__).parent / "skills" / "wirecall" / "SKILL.md"


def register(ctx):
    """Register the wirecall skill. Load only when the user explicitly asks to use wirecall."""
    if _SKILL.is_file():
        ctx.register_skill("wirecall", _SKILL)
`
}

type registryRepository struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

const nonEgressURIs = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"

type registrySetup struct {
	InstallFromCheckout string    `json:"installFromCheckout"`
	Stdio               MCPServer `json:"stdio"`
}

// RegistryServer describes a source checkout, not a published listing.
// The Registry has no Go package type. Keep packages empty until a supported
// artifact exists; custom setup instructions belong in publisher metadata.
type RegistryServer struct {
	Schema      string                   `json:"$schema"`
	Name        string                   `json:"name"`
	Title       string                   `json:"title"`
	Description string                   `json:"description"`
	Version     string                   `json:"version"`
	WebsiteURL  string                   `json:"websiteUrl"`
	Repository  registryRepository       `json:"repository"`
	Packages    []json.RawMessage        `json:"packages"`
	Meta        map[string]registrySetup `json:"_meta"`
}

func registryServer() RegistryServer {
	return RegistryServer{
		Schema:      nonEgressURIs,
		Name:        RegistryName,
		Title:       DisplayName,
		Description: Description,
		Version:     contracts.Version,
		WebsiteURL:  Repository + "#install",
		Repository:  registryRepository{URL: Repository, Source: "github"},
		Packages:    []json.RawMessage{},
		Meta: map[string]registrySetup{
			"io.modelcontextprotocol.registry/publisher-provided": {
				InstallFromCheckout: "go install ./cmd/wirecall",
				Stdio:               mcpConfig().MCPServers[Name],
			},
		},
	}
}
