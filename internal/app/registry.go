package app

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Registry holds the research engines by command name.
type Registry struct {
	mu      sync.RWMutex
	engines map[string]*entry
}

type entry struct {
	key    []string // keep component boundaries even for command names containing spaces
	engine contracts.Engine
}

// NewRegistry returns an empty registry (tests use their own).
func NewRegistry() *Registry { return &Registry{engines: map[string]*entry{}} }

var defaultRegistry = NewRegistry()

// Default returns the process-wide registry populated by init() functions.
func Default() *Registry { return defaultRegistry }

// Register adds e to the default registry. It panics on an invalid spec, a
// duplicate path, or a path that is a prefix of another (a CLI group cannot
// also be a command), so mistakes fail at startup and in every test.
func Register(e contracts.Engine) { defaultRegistry.Register(e) }

// Register adds e; see the package-level Register.
func (r *Registry) Register(e contracts.Engine) { r.register(e.Spec(), e) }

func (r *Registry) register(spec contracts.EngineSpec, e contracts.Engine) {
	if err := spec.Validate(); err != nil {
		panic("app.Register: " + err.Error())
	}
	name := spec.Name()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.engines[name]; dup {
		panic(fmt.Sprintf("app.Register: duplicate engine %q", name))
	}
	for other := range r.engines {
		if strings.HasPrefix(other+" ", name+" ") || strings.HasPrefix(name+" ", other+" ") {
			panic(fmt.Sprintf("app.Register: %q and %q overlap; a command group cannot also be a command", name, other))
		}
	}
	r.engines[name] = &entry{slices.Clone(spec.Path), e}
}

// All returns every engine sorted by path.
func (r *Registry) All() []contracts.Engine {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entries := make([]*entry, 0, len(r.engines))
	for _, e := range r.engines {
		entries = append(entries, e)
	}
	slices.SortFunc(entries, func(a, b *entry) int { return slices.Compare(a.key, b.key) })
	out := make([]contracts.Engine, len(entries))
	for i, e := range entries {
		out[i] = e.engine
	}
	return out
}

// Lookup finds an engine by exact path, e.g. {"linkedin", "profile"}.
func (r *Registry) Lookup(path []string) (contracts.Engine, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.engines[strings.Join(path, " ")]
	if !ok {
		return nil, false
	}
	return e.engine, true
}

// AllFixedOrigins returns the sorted, unique fixed origins declared by every
// engine's sources. `verify --origins` merges these with the catalog's
// allowed origins to produce docs/ORIGINS.lock.
func (r *Registry) AllFixedOrigins() []string {
	var out []string
	for _, e := range r.All() {
		for _, src := range e.Spec().Sources {
			out = append(out, src.Origins...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
