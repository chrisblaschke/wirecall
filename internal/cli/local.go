package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chrisblaschke/wirecall/connectors"
	"github.com/chrisblaschke/wirecall/internal/catalog"
	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/integrations"
	"github.com/chrisblaschke/wirecall/internal/mcp"
	"github.com/chrisblaschke/wirecall/internal/output"
	"github.com/chrisblaschke/wirecall/internal/skillcheck"
	"github.com/chrisblaschke/wirecall/internal/zdrverify"
)

var usage = map[string]string{
	"commands":     "[--json]",
	"schema":       "<command...>",
	"sources":      "[command...] [--json]",
	"verify":       "[--origins | --self | --repo DIR | --skill PATH] [--json]",
	"audit-skill":  "<path> [--recursive] [--fail-on critical|high|medium|low] | --list-rules",
	"integrations": "list | generate [DIR] | install TARGET [--dest DIR] [--dry-run]",
	"mcp":          "[--http] [--tool-prefix PREFIX] [--tools LIST] [--max-requests 1..100]",
	"completions":  "bash | zsh | fish",
	"version":      "",
	"api browse":   "",
}

func (cmd *command) local(name string, argv []string) error {
	f := cmd.f
	var opts mcp.Options
	var http, origins, self, list, recursive bool
	var repo, skill, fail, dest string
	text, ok := usage[name]
	if !ok {
		return c.UsageError("unknown command " + name + "; try wirecall help")
	}
	bad := c.UsageError("usage: wirecall " + name + " " + text)
	switch name {
	case "mcp":
		opts.Config = f.opts.Config
		f.BoolVar(&http, "http", false, "Authenticated loopback HTTP instead of stdio")
		f.StringVar(&opts.Prefix, "tool-prefix", "", "Literal tool name prefix")
		f.StringVar(&opts.Tools, "tools", "", "Comma-separated allowlist, +name adds to defaults")
		f.IntVar(&opts.MaxRequests, "max-requests", 100, "Maximum requests per invocation")
	case "verify":
		f.BoolVar(&origins, "origins", false, "List fixed origins")
		f.BoolVar(&self, "self", false, "Verify source in current directory")
		f.StringVar(&repo, "repo", "", "Source root")
		f.StringVar(&skill, "skill", "", "Check a skill file or directory")
	case "audit-skill":
		f.BoolVar(&list, "list-rules", false, "List rules")
		f.BoolVar(&recursive, "recursive", false, "Descend into directories")
		f.StringVar(&fail, "fail-on", "high", "Severity threshold")
	case "integrations":
		f.StringVar(&dest, "dest", "", "Installation path")
		f.BoolVar(&f.dry, "dry-run", false, "Preview changes")
	}
	pos, err := f.parse(argv)
	if err != nil {
		return err
	}
	if f.help {
		fmt.Fprintln(cmd.out, bad.Message)
		return nil
	}
	fm, err := f.formatter(cmd.out, cmd.stderr)
	if err != nil {
		return err
	}
	machine := fm.Format != output.FormatTable && fm.Format != output.FormatMD
	json := func(v any) error { return output.WriteJSON(cmd.out, v, fm.Format == output.FormatJSON) }
	if len(pos) > 0 && (name == "api browse" || name == "verify" || name == "mcp" || name == "version" || name == "commands") {
		return bad
	}
	switch name {
	case "version":
		if f.format != "auto" && machine {
			return json(map[string]string{"version": c.Version, "schema_version": c.SchemaVersion})
		}
		_, err = fmt.Fprintln(cmd.out, "wirecall", c.Version)
	case "commands":
		specs := []c.EngineSpec{}
		for _, e := range cmd.app.Registry.All() {
			specs = append(specs, e.Spec())
		}
		if machine {
			return json(specs)
		}
		return cmd.list(nil)
	case "schema":
		if e, ok := cmd.app.Registry.Lookup(pos); ok {
			return json(e.Spec())
		}
		return bad
	case "sources":
		engines := cmd.engines(pos)
		if len(engines) == 0 {
			return c.UsageError("no matching engines")
		}
		return fm.RenderSources(cmd.out, engines)
	case "completions":
		if len(pos) != 1 {
			return bad
		}
		return cmd.completions(pos[0])
	case "mcp":
		if opts.MaxRequests < 1 || f.set("tools") && opts.Tools == "" {
			return bad
		}
		server, err := mcp.New(cmd.app, opts)
		if err != nil {
			return err
		}
		if http {
			return server.ServeLoopbackHTTP(cmd.ctx, cmd.stderr)
		}
		return server.ServeStdio(cmd.ctx, cmd.in, cmd.out)
	case "api browse":
		cat, err := catalog.LoadFS(connectors.FS)
		if err != nil {
			return err
		}
		in, _ := cmd.in.(*os.File)
		if !fm.IsTTY || f.opts.Config.Term == "dumb" {
			in = nil
		}
		_, err = output.Browse(in, cmd.out, output.BrowseItemsFrom(cat.Providers()), fm.Color)
		return err
	case "integrations":
		if len(pos) == 0 || len(pos) > 2 {
			return bad
		}
		var changes []integrations.FileChange
		switch pos[0] {
		case "list":
			if len(pos) != 1 || dest != "" || f.dry {
				return bad
			}
			if machine {
				return json(integrations.Targets())
			}
			_, err = fmt.Fprintln(cmd.out, strings.Join(integrations.Targets(), "\n"))
			return err
		case "generate":
			if dest != "" {
				return bad
			}
			dir := "integrations"
			if len(pos) == 2 {
				dir = pos[1]
			}
			if dir == "" {
				return bad
			}
			changes, err = integrations.GenerateAll(dir, f.dry)
		case "install":
			if len(pos) != 2 || !slices.Contains(integrations.Targets(), pos[1]) {
				return bad
			}
			if dest == "" {
				dest = filepath.Join("integrations", pos[1])
			}
			changes, err = integrations.InstallTarget(pos[1], dest, f.dry)
		default:
			return bad
		}
		if err != nil {
			return err
		}
		if machine {
			return json(changes)
		}
		for _, v := range changes {
			fmt.Fprintf(cmd.out, "%-10s %s\n", v.Status, output.Safe(v.Path))
		}
	case "audit-skill":
		if list {
			if len(pos) > 0 {
				return bad
			}
			if machine {
				return json(skillcheck.Rules())
			}
			for _, r := range skillcheck.Rules() {
				fmt.Fprintln(cmd.out, r.ID, r.Severity, r.Description)
			}
			return nil
		}
		if len(pos) != 1 || !slices.Contains([]string{"critical", "high", "medium", "low"}, fail) {
			return bad
		}
		return cmd.audit(pos[0], recursive, c.Severity(fail), machine)
	case "verify":
		if f.set("repo") && repo == "" || f.set("skill") && skill == "" || origins && (self || repo != "" || skill != "") || skill != "" && (self || repo != "") {
			return bad
		}
		if origins {
			cat, err := catalog.LoadFS(connectors.FS)
			if err != nil {
				return err
			}
			all := cmd.app.Registry.AllFixedOrigins()
			for _, entry := range cat.AllowedOrigins() {
				all = append(all, entry.Origin)
			}
			if f.format == "auto" {
				fm.Format = output.FormatTable
			}
			return fm.RenderOrigins(cmd.out, all)
		}
		if skill != "" {
			return cmd.audit(skill, true, c.SeverityLow, machine)
		}
		if repo == "" {
			repo = "."
		}
		return cmd.verify(repo, machine)
	}
	return err
}

func (cmd *command) audit(path string, recursive bool, fail c.Severity, machine bool) error {
	opts := skillcheck.Options{Recursive: recursive, FailOn: fail, IncludeLow: true}
	var report *c.SkillAuditReport
	var err error
	if path == "-" {
		report, err = skillcheck.ScanReader("-", cmd.in, opts)
	} else {
		report, err = skillcheck.ScanPath(path, opts)
	}
	if err != nil {
		return err
	}
	if !report.OK {
		cmd.exit = c.ExitAudit
	}
	if machine {
		return output.WriteJSON(cmd.out, report, cmd.f.format == "json")
	}
	cmd.showReport(report)
	return nil
}

func (cmd *command) showReport(r *c.SkillAuditReport) {
	fmt.Fprintf(cmd.out, "%s: %d files, %d findings\n", output.Safe(r.Path), r.FilesScanned, len(r.Findings))
	for _, v := range r.Findings {
		fmt.Fprintf(cmd.out, "%s:%d: %s %s · %s\n  %s\n", output.Safe(v.File), v.Line, v.Severity, v.RuleID, v.Message, v.Remediation)
	}
}

func (cmd *command) verify(repo string, machine bool) error {
	source, err := zdrverify.VerifyRepo(repo)
	if err != nil {
		return err
	}
	var reports []*c.SkillAuditReport
	ok := source.OK()
	for _, dir := range []string{"integrations", "skills"} {
		path := filepath.Join(repo, dir)
		r, err := skillcheck.ScanPath(path, skillcheck.Options{Recursive: true, IncludeLow: true, FailOn: c.SeverityLow})
		if err != nil {
			return err
		}
		ok = ok && r.OK && r.FilesScanned > 0
		reports = append(reports, r)
	}
	if !ok {
		cmd.exit = c.ExitAudit
	}
	violations := []string{}
	for _, v := range source.Violations {
		violations = append(violations, fmt.Sprint(v))
	}
	if machine {
		return output.WriteJSON(cmd.out, map[string]any{
			"ok": ok, "repo": repo, "source": map[string]any{"ok": source.OK(), "files_scanned": source.FilesScanned, "violations": violations}, "skills": reports,
		}, true)
	}
	fmt.Fprintf(cmd.out, "Source: %d files, %d violations\n", source.FilesScanned, len(violations))
	for _, v := range violations {
		fmt.Fprintln(cmd.out, output.Safe(v))
	}
	for _, r := range reports {
		cmd.showReport(r)
	}
	return nil
}
