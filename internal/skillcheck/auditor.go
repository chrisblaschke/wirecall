// Package skillcheck inspects local skill text without running it or resolving
// references. A clean report means no selected pattern met the failure threshold.
package skillcheck

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Options controls discovery, the per-file read limit and the report verdict.
type Options struct {
	Recursive        bool
	FailOn           contracts.Severity // defaults to high
	MaxFiles         int                // bounds file and directory counts separately, zero means unlimited
	MaxFileSizeBytes int64              // defaults to 2 MiB
	IncludeLow       bool
}

func rank(s contracts.Severity) int {
	switch s {
	case contracts.SeverityCritical:
		return 4
	case contracts.SeverityHigh, "":
		return 3
	case contracts.SeverityMedium:
		return 2
	case contracts.SeverityLow:
		return 1
	}
	return 0
}

// ShouldFail evaluates the findings independently of the original threshold.
// Missing reports and invalid thresholds fail closed.
func ShouldFail(report *contracts.SkillAuditReport, failOn contracts.Severity) bool {
	threshold := rank(failOn)
	if report == nil || threshold == 0 {
		return true
	}
	for _, f := range report.Findings {
		if rank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

func newReport(path string, opts Options) (*contracts.SkillAuditReport, error) {
	if rank(opts.FailOn) == 0 {
		return nil, fmt.Errorf("invalid audit severity %q", opts.FailOn)
	}
	if opts.MaxFiles < 0 || opts.MaxFileSizeBytes < 0 {
		return nil, fmt.Errorf("negative audit limit")
	}
	return &contracts.SkillAuditReport{
		SchemaVersion: contracts.SchemaVersion, Path: path, Findings: []contracts.SkillFinding{},
	}, nil
}

// ScanPath reads a regular file of any name, stdin ("-"), or a skill directory.
// Directory traversal is lexical, skips links and special files, and descends
// into subdirectories only when Recursive is set.
func ScanPath(path string, opts Options) (*contracts.SkillAuditReport, error) {
	if path == "-" {
		return ScanReader(path, os.Stdin, opts)
	}
	report, err := newReport(path, opts)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: expected a regular file or directory", path)
	}
	dir, name := path, "."
	if !info.IsDir() {
		dir, name = filepath.Dir(path), filepath.Base(path)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	return scanTree(root, name, report, opts)
}

// ScanLocal confines all lookups, including intermediate symlinks, to the
// working directory. Unlike ScanPath, it never interprets "-" as stdin.
func ScanLocal(path string, opts Options) (*contracts.SkillAuditReport, error) {
	if !filepath.IsLocal(path) || path == "-" {
		return nil, fmt.Errorf("expected a local skill path")
	}
	root, err := os.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	report, err := newReport(path, opts)
	if err != nil {
		return nil, err
	}
	return scanTree(root, filepath.ToSlash(filepath.Clean(path)), report, opts)
}

func scanTree(root *os.Root, name string, report *contracts.SkillAuditReport, opts Options) (*contracts.SkillAuditReport, error) {
	info, err := root.Lstat(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: expected a regular file or directory", report.Path)
	}
	tree := root.FS()
	if opts.MaxFiles > 0 {
		tree = &limitedTree{FS: tree, root: root, limit: opts.MaxFiles}
	}
	err = fs.WalkDir(tree, name, func(rel string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if rel != name && (!opts.Recursive || entry.Name() == ".git") {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || (info.IsDir() && !skillFile(entry.Name())) {
			return nil
		}
		f, err := root.Open(filepath.FromSlash(rel))
		if err != nil {
			return err
		}
		defer f.Close()
		file := report.Path
		if info.IsDir() {
			child, err := filepath.Rel(filepath.FromSlash(name), filepath.FromSlash(rel))
			if err != nil {
				return err
			}
			file = filepath.Join(report.Path, child)
		}
		return scan(report, file, f, opts)
	})
	if err != nil {
		return nil, err
	}
	report.OK = !ShouldFail(report, opts.FailOn)
	return report, nil
}

// WalkDir normally reads every entry before the first callback. Bound
// discovery as well as reads, including trees of empty directories.
type limitedTree struct {
	fs.FS
	root               *os.Root
	limit, files, dirs int
}

func (tree *limitedTree) ReadDir(name string) ([]fs.DirEntry, error) {
	dir, err := tree.root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var entries []fs.DirEntry
	for {
		batch, err := dir.ReadDir(128)
		for _, entry := range batch {
			if entry.IsDir() {
				tree.dirs++
			} else {
				tree.files++
			}
			if tree.files > tree.limit {
				return nil, fmt.Errorf("audit exceeds %d file limit", tree.limit)
			}
			if tree.dirs > tree.limit {
				return nil, fmt.Errorf("audit exceeds %d directory limit", tree.limit)
			}
			entries = append(entries, entry)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, nil
}

func skillFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case "", ".md", ".markdown", ".mdx", ".txt", ".rst", ".json", ".jsonc", ".yaml", ".yml", ".toml",
		".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd", ".py", ".rb", ".pl", ".lua",
		".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".html", ".htm":
		return true
	}
	return false
}

// ScanReader audits a named stream without closing it.
func ScanReader(name string, r io.Reader, opts Options) (*contracts.SkillAuditReport, error) {
	report, err := newReport(name, opts)
	if err != nil {
		return nil, err
	}
	if err := scan(report, name, r, opts); err != nil {
		return nil, err
	}
	report.OK = !ShouldFail(report, opts.FailOn)
	return report, nil
}

func scan(report *contracts.SkillAuditReport, file string, r io.Reader, opts Options) error {
	limit := opts.MaxFileSizeBytes
	if limit == 0 {
		limit = 2 << 20
	}
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if int64(len(data)) == limit {
		var extra [1]byte
		if _, err := io.ReadFull(r, extra[:]); err == nil {
			return fmt.Errorf("%s: exceeds %d byte audit limit", file, limit)
		} else if err != io.EOF {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	report.FilesScanned++
	rules := catalog()
	lastLine := make([]int, len(rules))
	clauses(string(data), func(line int, clause string) {
		for i, rule := range rules {
			if lastLine[i] == line || (rule.Severity == contracts.SeverityLow && !opts.IncludeLow) {
				continue
			}
			if rule.matches(clause) {
				report.Findings = append(report.Findings, contracts.SkillFinding{
					RuleID: rule.ID, Severity: rule.Severity, File: file, Line: line,
					Message: rule.Description, Remediation: rule.Remediation,
				})
				lastLine[i] = line
			}
		}
	})
	return nil
}
