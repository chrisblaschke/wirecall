// Package plan validates and renders catalog requests without reading
// credentials or contacting providers. Only BuiltPlan.Public is suitable for
// display. Credentials never pass through here: transport injects
// GITHUB_TOKEN and SEC_EDGAR_USER_AGENT for the declaring provider's origins.
package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

const Redacted = "[REDACTED]"

type Planner struct{}

type BuiltPlan struct {
	Public          contracts.RequestPlan
	ResolvedPath    string              `json:"-"`
	QueryParams     map[string][]string `json:"-"`
	Headers         map[string]string   `json:"-"`
	EffectiveAuth   contracts.AuthSpec  `json:"-"`
	AllowedOrigins  []string            `json:"-"`
	EffectiveArgs   map[string]any      `json:"-"`
	sensitiveParams []string
}

var (
	hostPattern  = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	loopbackIPv4 = regexp.MustCompile(`^127(\.[0-9]{1,3}){3}$`)
	placeholder  = regexp.MustCompile(`\{[A-Za-z0-9_.-]+\}`)
	headerName   = regexp.MustCompile("^[!#$%&'*+.^_\x60|~A-Za-z0-9-]+$")
)

func (p Planner) validOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || origin != u.Scheme+"://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil || port[0] == '0' {
			return false
		}
	}
	host := u.Hostname()
	return u.Scheme == "https" && hostPattern.MatchString(host) && !strings.EqualFold(host, "localhost") && !loopbackIPv4.MatchString(host)
}

// PageLimit is shared by the plan preview and the execution loop.
func PageLimit(op contracts.OperationSpec, opts contracts.ExecutionOptions) int {
	if !opts.AllPages || op.Pagination == nil {
		return 1
	}
	if opts.MaxPages > 0 {
		return opts.MaxPages
	}
	if op.Pagination.MaxPagesDefault > 0 {
		return op.Pagination.MaxPagesDefault
	}
	return 10
}

func (p Planner) Build(provider contracts.ProviderSpec, op contracts.OperationSpec, rawArgs map[string]any, opts contracts.ExecutionOptions) (*BuiltPlan, error) {
	if op.ProviderID != "" && op.ProviderID != provider.ID {
		return nil, errors.New("operation belongs to another provider")
	}
	if !slices.Contains(provider.AllowedOrigins, op.Origin) || !p.validOrigin(op.Origin) {
		return nil, errors.New("invalid or disallowed operation origin")
	}
	if !op.ReadOnly || !contracts.ReadMethod(op.Method) {
		return nil, errors.New("catalog operations must be read-only GET or HEAD")
	}
	if opts.MaxPages < 0 || opts.TimeoutMs < 0 {
		return nil, errors.New("negative execution limit")
	}
	auth := provider.Auth
	if auth.Type == "" {
		auth.Type = contracts.AuthNone
	}
	b := &BuiltPlan{
		EffectiveAuth: auth, AllowedOrigins: slices.Clone(provider.AllowedOrigins), EffectiveArgs: make(map[string]any),
		QueryParams: make(url.Values), Headers: make(map[string]string),
	}
	pub := &b.Public
	*pub = contracts.RequestPlan{ProviderID: provider.ID, OperationID: op.ID, Method: op.Method, Origin: op.Origin,
		QueryPreview: make(url.Values), HeadersPreview: make(map[string]string),
		AuthType: auth.Type, AuthRequired: auth.Required(), AuthEnvHint: auth.EnvVar,
		DataDisclosure: slices.Clone(op.Privacy.DataSent), PageLimit: PageLimit(op, opts)}
	maps.Copy(b.Headers, provider.DefaultHeaders)
	maps.Copy(pub.HeadersPreview, provider.DefaultHeaders)
	path, publicPath := map[string]string{}, map[string]string{}
	for _, spec := range op.Params {
		value, ok := rawArgs[spec.Name]
		if !ok {
			if spec.Default != nil {
				value = spec.Default
			} else if spec.Required {
				return nil, fmt.Errorf("missing required parameter %q", spec.Name)
			} else {
				continue
			}
		}
		vals, valid := validate(spec, value)
		if !valid {
			return nil, fmt.Errorf("invalid %s or enum for parameter %q", spec.Type, spec.Name)
		}
		b.EffectiveArgs[spec.Name] = value
		shown := slices.Clone(vals)
		if spec.Sensitive {
			b.sensitiveParams = append(b.sensitiveParams, vals...)
			shown = []string{Redacted}
		}
		if len(op.Privacy.DataSent) == 0 {
			pub.DataDisclosure = append(pub.DataDisclosure, spec.Name)
		}
		switch spec.In {
		case "path":
			if len(vals) != 1 || !validSegment(vals[0], spec.EncodeSlash) || !strings.Contains(op.Path, "{"+spec.Name+"}") {
				return nil, fmt.Errorf("invalid path parameter %q", spec.Name)
			}
			path[spec.Name] = url.PathEscape(vals[0])
			publicPath[spec.Name] = path[spec.Name]
			if spec.Sensitive {
				publicPath[spec.Name] = Redacted
			}
		case "query":
			b.QueryParams[spec.Name] = vals
			pub.QueryPreview[spec.Name] = shown
		default:
			return nil, errors.New("unsupported parameter location")
		}
	}
	for name := range rawArgs {
		if _, ok := b.EffectiveArgs[name]; !ok {
			return nil, errors.New("unknown parameter name")
		}
	}
	var err error
	b.ResolvedPath, err = renderPath(op.Path, path, true)
	if err != nil {
		return nil, err
	}
	pub.Path, err = renderPath(op.Path, publicPath, true)
	if err != nil {
		return nil, err
	}
	pub.URL = op.Origin + pub.Path
	for k, v := range b.Headers {
		if !validHeader(k, v) {
			return nil, errors.New("invalid request header")
		}
	}
	return b, nil
}

func validSegment(s string, encodeSlash bool) bool {
	if s == "" || !utf8.ValidString(s) || strings.Contains(s, "\\") || strings.IndexFunc(s, unicode.IsControl) >= 0 || (!encodeSlash && strings.Contains(s, "/")) {
		return false
	}
	for part := range strings.SplitSeq(s, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return true
}

func renderPath(template string, segments map[string]string, allowEncodedSlash bool) (string, error) {
	// Only parameter values validated above may supply an encoded slash.
	if strings.Contains(strings.ToLower(template), "%2f") {
		return "", errors.New("unsafe request path")
	}
	path := placeholder.ReplaceAllStringFunc(template, func(token string) string {
		if s, ok := segments[token[1:len(token)-1]]; ok {
			return s
		}
		return token
	})
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#{} ") {
		return "", errors.New("invalid or unresolved request path")
	}
	for s := range strings.SplitSeq(path, "/") {
		if s == "" {
			continue
		}
		decoded, err := url.PathUnescape(s)
		if err != nil || !validSegment(decoded, allowEncodedSlash) {
			return "", errors.New("unsafe request path")
		}
	}
	return path, nil
}

func validate(spec contracts.ParamSpec, v any) ([]string, bool) {
	data, err := json.Marshal(v)
	if err != nil || string(data) == "null" {
		return nil, false
	}
	switch spec.Type {
	case "string":
		if _, ok := v.(string); !ok {
			return nil, false
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return nil, false
		}
	case "integer", "number":
		f, err := strconv.ParseFloat(string(data), 64)
		if err != nil || spec.Type == "integer" && math.Trunc(f) != f {
			return nil, false
		}
	case "array":
		if data[0] != '[' {
			return nil, false
		}
	case "object":
		if data[0] != '{' {
			return nil, false
		}
	default:
		return nil, false
	}
	vals := values(data)
	if len(spec.Enum) > 0 {
		for _, s := range vals {
			if !slices.Contains(spec.Enum, s) {
				return nil, false
			}
		}
	}
	return vals, true
}

func values(raw []byte) []string {
	if raw[0] != '[' {
		return []string{scalar(raw)}
	}
	var arr []json.RawMessage
	json.Unmarshal(raw, &arr)
	out := make([]string, len(arr))
	for i, item := range arr {
		out[i] = scalar(item)
	}
	return out
}

func scalar(raw []byte) string {
	if raw[0] == '"' {
		var s string
		json.Unmarshal(raw, &s)
		return s
	}
	return string(raw)
}

func validHeader(k, v string) bool {
	return headerName.MatchString(k) && strings.IndexFunc(v, unicode.IsControl) < 0
}

// Request returns the wire request for the first page. It holds no
// credential; transport adds the provider's optional token or required
// User-Agent only for that provider's own origins.
func (b *BuiltPlan) Request() contracts.HTTPRequest { return b.RequestWith(nil) }

// RequestWith returns the wire request with query parameters overridden, for
// page and offset traversal (e.g. {"page": "2"}).
func (b *BuiltPlan) RequestWith(query map[string]string) contracts.HTTPRequest {
	q := url.Values(maps.Clone(b.QueryParams))
	for k, v := range query {
		q.Set(k, v)
	}
	u := b.Public.Origin + b.ResolvedPath
	if encoded := q.Encode(); encoded != "" {
		u += "?" + encoded
	}
	return contracts.HTTPRequest{Source: b.Public.ProviderID, Method: b.Public.Method, URL: u, Header: maps.Clone(b.Headers)}
}

// SensitiveValues are argument values marked sensitive. Callers redact them
// from traces and error messages; never display them.
func (b *BuiltPlan) SensitiveValues() []string { return slices.Clone(b.sensitiveParams) }
