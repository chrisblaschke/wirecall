// Package cli is wirecall's command-line adapter. Engines own command
// metadata, argument semantics, destinations, plans and execution.
package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"

	"github.com/chrisblaschke/wirecall/internal/app"
	"github.com/chrisblaschke/wirecall/internal/cli/args"
	"github.com/chrisblaschke/wirecall/internal/config"
	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/output"
)

type command struct {
	ctx         context.Context
	app         *app.App
	in          io.Reader
	out, stderr io.Writer
	f           *flags
	exit        int
}

func Main(argv []string, in io.Reader, out, stderr io.Writer) int {
	env, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, "wirecall:", output.Safe(err.Error()))
		return c.ExitConfig
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	return run(ctx, app.New(), env, argv, in, out, stderr)
}

func run(ctx context.Context, a *app.App, env config.Env, argv []string, in io.Reader, out, stderr io.Writer) int {
	cmd := command{ctx: ctx, app: a, in: in, out: out, stderr: stderr, f: newFlags()}
	cmd.f.opts.Config = env
	if err := cmd.dispatch(argv); err != nil {
		d := c.ErrorFrom(err)
		fmt.Fprintln(stderr, "wirecall:", output.Safe(d.Message))
		return d.ExitCode
	}
	return cmd.exit
}

func (cmd *command) dispatch(argv []string) error {
	if len(argv) > 0 && argv[0] == "--version" {
		argv = slices.Concat([]string{"version"}, argv[1:])
	}
	// Locate the command without consuming leading global options. Parse them
	// with the selected command so unused flags are never silently accepted.
	var prefix []string
	if len(argv) > 0 && strings.HasPrefix(argv[0], "-") {
		probe := newFlags()
		probe.research(c.EngineSpec{})
		if err := probe.Parse(argv); err != nil {
			return c.UsageError(err.Error())
		}
		prefix = argv[:len(argv)-probe.NArg()]
		argv = probe.Args()
		if len(argv) == 0 && !probe.help {
			return c.UsageError("missing command")
		}
	}
	if len(argv) == 0 {
		return cmd.help(nil, false)
	}
	if argv[0] == "help" {
		llm := slices.Contains(argv, "--llm")
		if e, ok := cmd.app.Registry.Lookup(argv[1:]); ok && !llm {
			return cmd.specHelp(app.Usage{Engine: e}.Spec())
		}
		return cmd.help(argv[1:], llm)
	}
	if argv[0] == "lookup" {
		spec := c.EngineSpec{
			Path:    []string{"lookup"},
			Summary: "Route a LinkedIn URL, email, web URL, domain or name to a research command.",
			Args: []c.ArgSpec{
				{Name: "target", Kind: c.ArgString, Positional: true, Required: true, Variadic: true, Help: "Public research target"},
				{Name: "no-smtp", Kind: c.ArgBool, Help: "Email only: skip recipient probes"},
				{Name: "no-pgp", Kind: c.ArgBool, Help: "Email only: skip OpenPGP lookup"},
				{Name: "no-gravatar", Kind: c.ArgBool, Help: "Email only: skip Gravatar lookup"},
			},
		}
		return cmd.research(spec, slices.Concat(prefix, argv[1:]))
	}
	for i := 1; i <= len(argv); i++ {
		if e, ok := cmd.app.Registry.Lookup(argv[:i]); ok {
			return cmd.research(app.Usage{Engine: e}.Spec(), slices.Concat(prefix, argv[i:]))
		}
	}
	if argv[0] == "api" && len(argv) > 1 && argv[1] == "browse" {
		return cmd.local("api browse", slices.Concat(prefix, argv[2:]))
	}
	if _, local := usage[argv[0]]; !local && (argv[0] == "api" || len(cmd.engines(argv[:1])) > 0) {
		if len(argv) > 1 && argv[1] != "--help" && argv[1] != "-h" {
			return c.UsageError("unknown command: " + strings.Join(argv[:2], " "))
		}
		return cmd.help(argv[:1], false)
	}
	return cmd.local(argv[0], slices.Concat(prefix, argv[1:]))
}

func (cmd *command) engines(path []string) []app.Usage {
	var matches []app.Usage
	for _, e := range cmd.app.Registry.All() {
		u := app.Usage{Engine: e}
		if p := u.Spec().Path; len(p) >= len(path) && slices.Equal(p[:len(path)], path) {
			matches = append(matches, u)
		}
	}
	return matches
}

func (cmd *command) research(spec c.EngineSpec, argv []string) error {
	f := cmd.f
	f.research(spec)
	pos, err := f.parse(argv)
	if err != nil {
		return err
	}
	if f.help {
		return cmd.specHelp(spec)
	}
	if f.jobs < 1 || f.jobs > 32 {
		return c.UsageError("--concurrency must be 1..32")
	}
	if f.opts.MaxRequests < 0 || f.opts.MaxRequests > app.CLIMaxRequests || f.set("max-requests") && f.opts.MaxRequests == 0 {
		return c.UsageError("--max-requests must be 1..500")
	}
	if f.limit <= 0 && (f.set("limit") || f.set("n")) {
		return c.UsageError("limit must be positive")
	}
	if f.set("sources") && len(f.sources) == 0 {
		return c.UsageError("empty --sources")
	}
	batch := slices.Index(pos, "-")
	if batch >= 0 && slices.Contains(pos[batch+1:], "-") {
		return c.UsageError("only one stdin target is allowed")
	}
	if f.path == "-" {
		f.path = ""
	}
	fm, err := f.formatter(cmd.out, cmd.stderr)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	if f.opts.TraceNet {
		f.opts.OnEvent = func(e c.NetEvent) { mu.Lock(); defer mu.Unlock(); output.WriteJSON(cmd.stderr, e, false) }
	}
	showRoute := spec.Name() == "lookup" && !f.quiet && batch < 0 && fm.Format != output.FormatJSONL && output.IsTerminal(cmd.stderr)
	if batch >= 0 {
		fm.Format = output.FormatJSONL
		fm.Color = false
	}
	write := func(w io.Writer) error {
		invoke := func(pos []string) error {
			spec, in, err := cmd.resolve(spec, pos)
			var p c.EnginePlan
			var r c.EngineResult
			if err == nil && showRoute {
				fmt.Fprintln(cmd.stderr, "lookup →", output.Safe(spec.Name()))
			}
			if err == nil && f.dry {
				p, err = cmd.app.Plan(spec.Path, in)
				if spec.MaxRequests > 0 && f.opts.MaxRequests > 0 {
					p.MaxRequests = f.opts.MaxRequests
				}
				if f.opts.Config.Search != nil && !in.NoIndex {
					for _, src := range spec.Sources {
						if src.Index {
							p.Notes = append(p.Notes, "Configured local search backend: "+f.opts.Config.Search.Origin+" (receives search queries)")
							break
						}
					}
				}
			} else if err == nil {
				r = cmd.app.Run(cmd.ctx, spec.Path, in, f.opts)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if batch < 0 {
					return err
				}
				r = c.NewResult(spec.Name())
				r.Fail(err)
				r.Query = map[string]any{"target": pos[batch]}
			} else if f.dry {
				return fm.RenderEnginePlan(w, p)
			}
			cmd.exit = max(cmd.exit, r.ExitCode())
			return fm.RenderEngineResult(w, r)
		}
		if batch < 0 {
			return invoke(pos)
		}
		return cmd.batch(pos, batch, invoke)
	}
	if f.path != "" {
		return output.StreamAtomic(f.path, write)
	}
	return write(cmd.out)
}

// batch streams complete items as workers finish, without buffering stdin.
func (cmd *command) batch(pos []string, index int, invoke func([]string) error) error {
	var wg sync.WaitGroup
	sem := make(chan struct{}, cmd.f.jobs)
	failure := make(chan error, 1)
	sc := bufio.NewScanner(cmd.in)
	sc.Buffer(nil, 1<<20)
loop:
	for sc.Scan() {
		target := strings.TrimSpace(sc.Text())
		if target == "" {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-cmd.ctx.Done():
			break loop
		}
		select {
		case err := <-failure:
			wg.Wait()
			return err
		default:
		}
		wg.Go(func() {
			defer func() { <-sem }()
			argv := slices.Clone(pos)
			argv[index] = target
			if err := invoke(argv); err != nil {
				select {
				case failure <- err:
				default:
				}
			}
		})
	}
	wg.Wait()
	select {
	case err := <-failure:
		return err
	default:
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return cmd.ctx.Err()
}

func (cmd *command) resolve(spec c.EngineSpec, pos []string) (c.EngineSpec, c.Input, error) {
	f := cmd.f
	in, err := f.input(spec, pos)
	if err != nil || spec.Name() != "lookup" {
		return spec, in, err
	}
	path, target := route(strings.TrimSpace(in.String("target")))
	delete(in.Args, "target")
	if path != "email verify" && len(in.Args) != 0 {
		return spec, in, c.UsageError("--no-smtp, --no-pgp and --no-gravatar require an email target")
	}
	e, ok := cmd.app.Registry.Lookup(strings.Fields(path))
	if !ok {
		return spec, in, c.UsageError(path + " is unavailable")
	}
	spec = e.Spec()
	local := *f
	local.values = in.Args
	pos = []string{target}
	if path == "people find" {
		if name, company, ok := strings.Cut(target, " @ "); ok {
			local.values = map[string]any{"name": strings.TrimSpace(name), "company": strings.TrimSpace(company)}
			pos = nil
		}
	}
	in, err = local.input(spec, pos)
	return spec, in, err
}

func route(s string) (path, target string) {
	if p := args.LinkedInRoute(s); p != "" {
		return "linkedin " + p, s
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		return "web scrape", s
	}
	validHost := func(h string) bool { return !strings.HasPrefix(h, "*.") && c.ValidFixedOrigin("https://"+h) }
	if host, _, ok := strings.Cut(lower, "/"); ok && validHost(host) {
		return "web scrape", "https://" + s
	}
	if name, domain, ok := strings.Cut(lower, "@"); ok && name != "" && !strings.ContainsAny(name, " /") && validHost(domain) {
		return "email verify", s
	}
	if validHost(lower) {
		return "company enrich", s
	}
	return "people find", s
}
