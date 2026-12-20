// Package app is the single execution path shared by the CLI and the MCP
// server: look up an engine, open one transport session, run, and fill in the
// envelope. It is the only package allowed to import internal/transport
// (rule R12), and only from session.go.
package app

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Request caps for --max-requests by surface.
const (
	CLIMaxRequests = 500
	MCPMaxRequests = 100
	DefaultTimeout = 60 * time.Second
)

// Session is one command's network boundary. transport.Session satisfies it;
// internal/app/session.go (B1) is the only place that constructs one.
type Session interface {
	contracts.Net
	// Summary returns counts and, when SessionOptions.TraceNet is set, the
	// full trace. Valid after Close too.
	Summary() contracts.NetworkSummary
	Close() error
}

// SessionOptions is everything the transport needs to enforce destination
// classes for one run. Seeds for the directed class come from Input.Args
// values whose ArgSpec has a Target kind.
type SessionOptions struct {
	Command     string
	Spec        contracts.EngineSpec
	Input       contracts.Input
	Config      config.Env // credentials stay in transport; engines never see them
	MaxRequests int
	TraceNet    bool
	OnEvent     func(contracts.NetEvent) // live --trace-net sink, may be nil
	MCP         bool                     // MCP surface: no local backend, MCP caps
}

// Options are per-invocation caller choices.
type Options struct {
	Config      config.Env
	MaxRequests int           // 0 uses the spec default; clamped to the surface ceiling
	Timeout     time.Duration // 0 uses the spec default (60s)
	TraceNet    bool
	OnEvent     func(contracts.NetEvent)
	MCP         bool
}

// App binds a registry to per-app session and searcher constructors.
type App struct {
	Registry *Registry
	Sessions func(SessionOptions) (Session, error)
	Searcher func(contracts.Net, *config.SearchBackend) contracts.WebSearcher
}

// New wires the default engines to the network boundary.
func New() *App {
	return &App{Registry: Default(), Sessions: newSession, Searcher: newSearcher}
}

func (a *App) lookup(path []string) (contracts.Engine, error) {
	if e, ok := a.Registry.Lookup(path); ok {
		return e, nil
	}
	return nil, contracts.UsageError(fmt.Sprintf("unknown command %q", strings.Join(path, " ")))
}

// Plan returns the --dry-run plan. It performs no I/O and always reports
// NetworkRequestsMade 0.
func (a *App) Plan(path []string, in contracts.Input) (contracts.EnginePlan, error) {
	e, err := a.lookup(path)
	if err != nil {
		return contracts.EnginePlan{}, err
	}
	spec := e.Spec()
	in = normalize(spec, in, nil)
	p, err := e.Plan(in)
	if err != nil {
		return contracts.EnginePlan{}, err
	}
	p.Command = spec.Name()
	if p.MaxRequests == 0 {
		p.MaxRequests = spec.MaxRequests
	}
	if p.Targets == nil {
		p.Targets = []contracts.PlannedAction{}
	}
	p.NetworkRequestsMade = 0
	return p, nil
}

// Run executes one engine and returns a complete envelope. It never panics.
func (a *App) Run(ctx context.Context, path []string, in contracts.Input, opts Options) (res contracts.EngineResult) {
	start := time.Now()
	command := strings.Join(path, " ")
	e, err := a.lookup(path)
	if err != nil {
		res = contracts.NewResult(command)
		res.Fail(err)
		return res
	}
	spec := e.Spec()
	command = spec.Name()
	warnings := []string{}
	in = normalize(spec, in, &warnings)

	maxReq := opts.MaxRequests
	if maxReq <= 0 {
		maxReq = spec.MaxRequests
	}
	ceiling := CLIMaxRequests
	if opts.MCP {
		ceiling = MCPMaxRequests
	}
	if maxReq > ceiling {
		warnings = append(warnings, fmt.Sprintf("max requests lowered from %d to %d", maxReq, ceiling))
		maxReq = ceiling
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
		if spec.TimeoutSec > 0 {
			timeout = time.Duration(spec.TimeoutSec) * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var sess Session = denyNet{}
	if spec.MaxRequests > 0 {
		if a.Sessions == nil {
			res = contracts.NewResult(command)
			res.Fail(errors.New("network transport is not wired (internal/app/session.go)"))
			return finish(res, command, start, nil, warnings, false)
		}
		s, err := a.Sessions(SessionOptions{Command: command, Spec: spec, Input: in, Config: opts.Config,
			MaxRequests: maxReq, TraceNet: opts.TraceNet, OnEvent: opts.OnEvent, MCP: opts.MCP})
		if err != nil {
			res = contracts.NewResult(command)
			res.Fail(err)
			return finish(res, command, start, nil, warnings, false)
		}
		sess = s
	}
	defer sess.Close()

	env := contracts.Env{Net: guardedNet{sess}}
	if !in.NoIndex && a.Searcher != nil && spec.MaxRequests > 0 {
		backend := opts.Config.Search
		if opts.MCP {
			backend = nil
		}
		env.Search = a.Searcher(env.Net, backend)
	}

	func() {
		defer func() {
			if r := recover(); r != nil {
				res = contracts.NewResult(command)
				res.Fail(fmt.Errorf("internal error in %s: %v", command, r))
			}
		}()
		res = e.Run(ctx, in, env)
	}()
	if res.Query == nil {
		res.Query = maps.Clone(in.Args)
	}
	return finish(res, command, start, sess, warnings, opts.TraceNet)
}

func finish(res contracts.EngineResult, command string, start time.Time, sess Session, warnings []string, trace bool) contracts.EngineResult {
	res.SchemaVersion = contracts.SchemaVersion
	res.Command = command
	if res.Items == nil {
		res.Items = []any{}
	}
	res.Count = len(res.Items)
	res.Warnings = append(warnings, res.Warnings...)
	res.OK = res.Error == nil
	if sess != nil {
		res.Network = sess.Summary()
		if !trace {
			res.Network.Trace = nil
		}
		if res.Network.HTTP+res.Network.DNS+res.Network.SMTP > 0 {
			res.UntrustedProviderOutput = true
		}
	}
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

// normalize applies the spec's limit bounds and arg defaults.
func normalize(spec contracts.EngineSpec, in contracts.Input, warnings *[]string) contracts.Input {
	args := maps.Clone(in.Args)
	if args == nil {
		args = map[string]any{}
	}
	for _, a := range spec.Args {
		if _, ok := args[a.Name]; !ok && a.Default != nil {
			args[a.Name] = a.Default
		}
	}
	in.Args = args
	if in.Limit <= 0 {
		in.Limit = spec.DefaultLimit
	}
	if spec.MaxLimit > 0 && in.Limit > spec.MaxLimit {
		if warnings != nil {
			*warnings = append(*warnings, fmt.Sprintf("limit lowered from %d to %d", in.Limit, spec.MaxLimit))
		}
		in.Limit = spec.MaxLimit
	}
	return in
}

// guardedNet turns a panic inside the network layer into an error at the
// call site. Engines call Net from their own goroutines, where the recover
// in Run cannot reach, so a transport bug must fail one request rather than
// kill the CLI or a long-running MCP server.
type guardedNet struct{ net contracts.Net }

func recoverNet(err *error) {
	if r := recover(); r != nil {
		*err = &contracts.NetError{Kind: contracts.ErrUnreachable, Msg: fmt.Sprintf("internal network error: %v", r)}
	}
}

func (g guardedNet) Fetch(ctx context.Context, r contracts.HTTPRequest) (resp *contracts.HTTPResponse, err error) {
	defer recoverNet(&err)
	return g.net.Fetch(ctx, r)
}

func (g guardedNet) Resolve(ctx context.Context, q contracts.DNSQuery) (ans contracts.DNSAnswer, err error) {
	defer recoverNet(&err)
	return g.net.Resolve(ctx, q)
}

func (g guardedNet) ProbeSMTP(ctx context.Context, p contracts.SMTPProbe) (res contracts.SMTPResult, err error) {
	defer recoverNet(&err)
	return g.net.ProbeSMTP(ctx, p)
}

// denyNet backs local-only engines (MaxRequests 0): any network use is a
// policy error rather than a nil-pointer panic.
type denyNet struct{}

func (denyNet) err() error {
	return &contracts.NetError{Kind: contracts.ErrScope, Msg: "this command is local only"}
}
func (d denyNet) Fetch(context.Context, contracts.HTTPRequest) (*contracts.HTTPResponse, error) {
	return nil, d.err()
}
func (d denyNet) Resolve(context.Context, contracts.DNSQuery) (contracts.DNSAnswer, error) {
	return contracts.DNSAnswer{}, d.err()
}
func (d denyNet) ProbeSMTP(context.Context, contracts.SMTPProbe) (contracts.SMTPResult, error) {
	return contracts.SMTPResult{}, d.err()
}
func (denyNet) Summary() contracts.NetworkSummary { return contracts.NetworkSummary{} }
func (denyNet) Close() error                      { return nil }
