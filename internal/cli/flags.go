package cli

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/app"
	"github.com/chrisblaschke/wirecall/internal/cli/args"
	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/output"
)

type flags struct {
	*flag.FlagSet
	format, path                       string
	fields, sources                    []string
	dry, quiet, noColor, help, noIndex bool
	jobs, limit, read                  int
	opts                               app.Options
	values                             map[string]any
}

func newFlags() *flags {
	f := &flags{FlagSet: flag.NewFlagSet("wirecall", flag.ContinueOnError), values: map[string]any{}}
	f.SetOutput(io.Discard)
	f.BoolVar(&f.help, "help", false, "Command help")
	f.BoolVar(&f.help, "h", false, "Command help")
	f.StringVar(&f.format, "format", "auto", "auto, table, json, jsonl, compact, csv, md")
	f.StringVar(&f.format, "f", "auto", "Output format")
	for _, s := range []string{"json", "jsonl", "compact", "csv", "md"} {
		f.BoolFunc(s, "Select "+s, func(v string) error {
			b, err := strconv.ParseBool(v)
			if b {
				f.format = s
			}
			return err
		})
	}
	f.BoolVar(&f.noColor, "no-color", false, "Disable terminal colors")
	return f
}

func (f *flags) research(spec c.EngineSpec) {
	f.StringVar(&f.path, "output", "", "Write result atomically to file")
	f.StringVar(&f.path, "o", "", "Output path")
	f.BoolVar(&f.dry, "dry-run", false, "Plan only, no network")
	f.BoolVar(&f.opts.TraceNet, "trace-net", false, "Write network events to stderr")
	f.BoolVar(&f.noIndex, "no-index", false, "Skip search indexes")
	f.BoolVar(&f.quiet, "quiet", false, "Hide progress")
	f.BoolVar(&f.quiet, "q", false, "Hide progress")
	f.IntVar(&f.jobs, "concurrency", 4, "Parallel batch workers (1..32)")
	f.IntVar(&f.opts.MaxRequests, "max-requests", 0, "Request cap (1..500)")
	f.IntVar(&f.limit, "n", 0, "Limit records")
	f.IntVar(&f.limit, "limit", 0, "Limit records")
	f.IntVar(&f.read, "read", 0, "Read discovered results (where supported)")
	f.Func("timeout", "Deadline, e.g. 30s", func(s string) error {
		d, err := args.Duration(s)
		if err != nil || d <= 0 {
			return fmt.Errorf("expected positive duration")
		}
		f.opts.Timeout = d
		return nil
	})
	f.Func("fields", "Comma-separated item fields", func(s string) error { f.fields = append(f.fields, s); return nil })
	f.Func("sources", "Comma-separated source IDs", func(s string) error { f.sources = append(f.sources, split(s)...); return nil })
	for _, a := range spec.Args {
		for _, name := range []string{a.Name, a.Short} {
			if name == "" || f.Lookup(name) != nil {
				continue
			}
			set := func(s string) error { return put(f.values, a, s, false) }
			if a.Kind == c.ArgBool {
				f.BoolFunc(name, a.Help, set)
			} else {
				f.Func(name, a.Help, set)
			}
		}
	}
}

func split(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// parse accepts flags before, after and between positionals. -- ends flags.
func (f *flags) parse(argv []string) ([]string, error) {
	var pos []string
	for len(argv) > 0 {
		if err := f.Parse(argv); err != nil {
			return nil, c.UsageError(err.Error())
		}
		consumed := len(argv) - len(f.Args())
		if consumed > 0 && argv[consumed-1] == "--" {
			return append(pos, f.Args()...), nil
		}
		if f.NArg() == 0 {
			break
		}
		pos = append(pos, f.Arg(0))
		argv = f.Args()[1:]
	}
	return pos, nil
}

func (f *flags) set(name string) bool {
	found := false
	f.Visit(func(v *flag.Flag) {
		if name == v.Name {
			found = true
		}
	})
	return found
}

func put(m map[string]any, a c.ArgSpec, s string, pos bool) error {
	var err error
	switch a.Kind {
	case c.ArgInt:
		m[a.Name], err = strconv.Atoi(s)
	case c.ArgBool:
		m[a.Name], err = strconv.ParseBool(s)
	case c.ArgList:
		values, _ := m[a.Name].([]string)
		if pos {
			m[a.Name] = append(values, s)
		} else {
			m[a.Name] = append(values, split(s)...)
		}
	case c.ArgKV:
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return fmt.Errorf("expected name=value for %s", a.Name)
		}
		pairs, _ := m[a.Name].(map[string]string)
		if pairs == nil {
			pairs = map[string]string{}
		}
		pairs[k] = v
		m[a.Name] = pairs
	default:
		m[a.Name] = s
	}
	return err
}

func (f *flags) input(spec c.EngineSpec, pos []string) (c.Input, error) {
	in := c.Input{Args: maps.Clone(f.values), Limit: f.limit, NoIndex: f.noIndex, Sources: f.sources, Read: f.read}
	for _, a := range spec.Args {
		if len(pos) == 0 {
			break
		}
		if !a.Positional {
			continue
		}
		if _, ok := in.Args[a.Name]; ok && a.Kind != c.ArgList {
			continue
		}
		n := 1
		if a.Variadic {
			n = len(pos)
		}
		values := pos[:n]
		pos = pos[n:]
		if a.Kind == c.ArgString && a.Variadic {
			values = []string{strings.Join(values, " ")}
		}
		if a.Kind == c.ArgList {
			in.Args[a.Name] = slices.Clone(in.List(a.Name))
		}
		if a.Kind == c.ArgKV {
			in.Args[a.Name] = maps.Clone(in.KV(a.Name))
		}
		for _, v := range values {
			if err := put(in.Args, a, v, true); err != nil {
				return in, c.UsageError(err.Error())
			}
		}
	}
	if len(pos) > 0 {
		return in, c.UsageError("unexpected argument; see wirecall " + spec.Name() + " --help")
	}
	return in, args.Validate(spec, &in)
}

func (f *flags) formatter(out, stderr io.Writer) (*output.Formatter, error) {
	env := f.opts.Config
	env.NoColor = env.NoColor || f.noColor
	fm, err := output.New(f.format, output.IsTerminal(out) && f.path == "", env)
	if err != nil {
		return nil, c.UsageError(err.Error())
	}
	fm.Stderr = stderr
	fm.Fields = f.fields
	return fm, nil
}
