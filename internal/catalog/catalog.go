// Package catalog loads and validates the free, read-only provider
// manifests. Any operation that is not read_only GET or HEAD fails the load.
package catalog

import (
	"cmp"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// Catalog is safe for concurrent reads. Treat nested slices and maps in
// returned specs as read-only.
type Catalog struct {
	providers     []contracts.ProviderSpec
	operations    []contracts.OperationSpec
	providerByID  map[string]int
	operationByID map[string]int
	aliases       map[string]int
}

// LoadFS reads one provider per JSON file. Any invalid manifest fails the
// entire load, so callers never see a partial allowlist.
func LoadFS(fsys fs.FS) (*Catalog, error) {
	c := &Catalog{
		providerByID:  make(map[string]int),
		operationByID: make(map[string]int),
		aliases:       make(map[string]int),
	}
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "schema" || d.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".json") {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		p, err := decode(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if _, ok := c.providerByID[p.ID]; ok {
			return fmt.Errorf("%s: duplicate provider ID %q", path, p.ID)
		}
		c.providerByID[p.ID] = len(c.providers)
		sortOperations(p.Operations)
		for _, op := range p.Operations {
			if _, ok := c.operationByID[op.ID]; ok {
				return fmt.Errorf("%s: duplicate operation ID %q", path, op.ID)
			}
			c.operationByID[op.ID] = len(c.operations)
			c.operations = append(c.operations, op)
		}
		c.providers = append(c.providers, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(c.providers, func(i, j int) bool { return c.providers[i].ID < c.providers[j].ID })
	sortOperations(c.operations)
	for i, p := range c.providers {
		c.providerByID[p.ID] = i
	}
	for i, op := range c.operations {
		c.operationByID[op.ID] = i
		for _, alias := range op.Aliases {
			if strings.TrimSpace(alias) == "" {
				continue
			}
			if j, exists := c.aliases[alias]; exists && j != i {
				c.aliases[alias] = -1 // Ambiguous aliases never resolve.
			} else {
				c.aliases[alias] = i
			}
		}
	}
	return c, nil
}

// Compare by index to avoid copying two entire operation specs per comparison.
func sortOperations(ops []contracts.OperationSpec) {
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
}

func (c *Catalog) Providers() []contracts.ProviderSpec   { return slices.Clone(c.providers) }
func (c *Catalog) Operations() []contracts.OperationSpec { return slices.Clone(c.operations) }

func (c *Catalog) Provider(id string) (contracts.ProviderSpec, bool) {
	i, ok := c.providerByID[id]
	if !ok {
		return contracts.ProviderSpec{}, false
	}
	return c.providers[i], true
}

func (c *Catalog) Operation(id string) (contracts.OperationSpec, bool) {
	i, ok := c.operationByID[id]
	if !ok {
		return contracts.OperationSpec{}, false
	}
	return c.operations[i], true
}

// OperationWithProvider gives canonical IDs precedence over unique aliases.
func (c *Catalog) OperationWithProvider(id string) (contracts.OperationSpec, contracts.ProviderSpec, bool) {
	op, ok := c.Operation(id)
	if !ok {
		i, found := c.aliases[id]
		if !found || i < 0 {
			return contracts.OperationSpec{}, contracts.ProviderSpec{}, false
		}
		op = c.operations[i]
	}
	p, ok := c.Provider(op.ProviderID)
	return op, p, ok
}

// NoKey reports whether the provider runs with no configuration at all.
// Only SEC EDGAR (required contact User-Agent) returns false.
func NoKey(p contracts.ProviderSpec) bool { return !p.Auth.Required() }

// Category falls back to the provider's category when omitted.
func Category(op contracts.OperationSpec, p contracts.ProviderSpec) string {
	return cmp.Or(op.Category, p.Category)
}

// Tags returns the sorted union of provider and operation tags.
func Tags(op contracts.OperationSpec, p contracts.ProviderSpec) []string {
	tags := slices.Concat(op.Tags, p.Tags)
	slices.Sort(tags)
	return slices.Compact(tags)
}

type CategoryCount struct {
	Category string `json:"category"`
	Count    int    `json:"count"`
}
type TagCount struct {
	Tag   string `json:"tag"`
	Count int    `json:"count"`
}
type OriginEntry struct {
	Origin     string   `json:"origin"`
	Providers  []string `json:"providers"`
	Operations []string `json:"operations"`
}
type CatalogStats struct {
	Providers  int `json:"providers"`
	Operations int `json:"operations"`
	Keyless    int `json:"keyless"`
	Origins    int `json:"origins"`
}

func (c *Catalog) Categories() []CategoryCount {
	counts := make(map[string]int)
	for _, op := range c.operations {
		p, _ := c.Provider(op.ProviderID)
		if category := Category(op, p); category != "" {
			counts[category]++
		}
	}
	out := make([]CategoryCount, 0, len(counts))
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		out = append(out, CategoryCount{k, counts[k]})
	}
	return out
}

func (c *Catalog) Tags() []TagCount {
	counts := make(map[string]int)
	for _, op := range c.operations {
		p, _ := c.Provider(op.ProviderID)
		for _, tag := range Tags(op, p) {
			if tag != "" {
				counts[tag]++
			}
		}
	}
	out := make([]TagCount, 0, len(counts))
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		out = append(out, TagCount{k, counts[k]})
	}
	return out
}

// AllowedOrigins includes even unused declarations for allowlist audits.
func (c *Catalog) AllowedOrigins() []OriginEntry {
	entries := make(map[string]*OriginEntry)
	for _, p := range c.providers {
		for _, origin := range p.AllowedOrigins {
			if entries[origin] == nil {
				entries[origin] = &OriginEntry{Origin: origin, Operations: []string{}}
			}
			e := entries[origin]
			e.Providers = append(e.Providers, p.ID)
		}
	}
	for _, op := range c.operations {
		e := entries[op.Origin]
		e.Operations = append(e.Operations, op.ID)
	}
	out := make([]OriginEntry, 0, len(entries))
	for _, origin := range slices.Sorted(maps.Keys(entries)) {
		out = append(out, *entries[origin])
	}
	return out
}

func (c *Catalog) Stats() CatalogStats {
	stats := CatalogStats{Providers: len(c.providers), Operations: len(c.operations), Origins: len(c.AllowedOrigins())}
	for _, op := range c.operations {
		p, _ := c.Provider(op.ProviderID)
		if NoKey(p) {
			stats.Keyless++
		}
	}
	return stats
}
