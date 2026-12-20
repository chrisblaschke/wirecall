package contracts

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Environment variable names a manifest may reference. internal/config is the
// only package that reads them; transport injects each value only into the
// origins of the provider that declares it.
const (
	EnvGitHubToken  = "GITHUB_TOKEN"
	EnvSECUserAgent = "SEC_EDGAR_USER_AGENT"
)

// Manifest auth types. Paid header, basic and query-key schemes were removed
// in v0.2: every catalog provider is free and works without an account.
const (
	AuthNone      = "none"       // no credential
	AuthBearer    = "bearer"     // optional GITHUB_TOKEN, raises GitHub's anonymous rate limit
	AuthUserAgent = "user_agent" // SEC_EDGAR_USER_AGENT, the contact identity the SEC requires
)

// Pagination styles. Cursor and link traversal were removed with the paid
// connectors that needed them.
const (
	PageStyle   = "page"
	OffsetStyle = "offset"
)

// ProviderSpec describes a free provider and its permitted read-only
// operations. AllowedOrigins contains exact HTTPS origins without paths.
// DefaultHeaders are public constants.
type ProviderSpec struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Description    string            `json:"description,omitempty"`
	Category       string            `json:"category,omitempty"`
	Tags           []string          `json:"tags,omitempty"`
	DocsURL        string            `json:"docs_url,omitempty"`
	PrivacyURL     string            `json:"privacy_url,omitempty"`
	VerifiedDate   string            `json:"verified_date,omitempty"` // YYYY-MM-DD
	AllowedOrigins []string          `json:"allowed_origins"`
	Auth           AuthSpec          `json:"auth"`
	DefaultHeaders map[string]string `json:"default_headers,omitempty"`
	RateLimit      *RateLimitSpec    `json:"rate_limit,omitempty"`
	Operations     []OperationSpec   `json:"operations"`
}

// Validate checks rules that JSON Schema cannot express: each operation
// belongs to this provider, uses one of its origins (compared literally,
// including the port), is read_only and uses GET or HEAD, and the auth block
// names only an allowlisted variable.
func (p ProviderSpec) Validate() error {
	if err := p.Auth.Validate(); err != nil {
		return err
	}
	for _, op := range p.Operations {
		if op.ProviderID != p.ID {
			return fmt.Errorf("operation %q belongs to a different provider", op.ID)
		}
		if !slices.Contains(p.AllowedOrigins, op.Origin) {
			return fmt.Errorf("operation %q uses an origin outside allowed_origins", op.ID)
		}
		if !op.ReadOnly {
			return fmt.Errorf("operation %q must be read_only", op.ID)
		}
		if !ReadMethod(op.Method) {
			return fmt.Errorf("operation %q must use GET or HEAD, not %q", op.ID, op.Method)
		}
	}
	return nil
}

// PathPlaceholder matches the parameter names used in provider paths.
var PathPlaceholder = regexp.MustCompile(`\{([A-Za-z0-9_.-]+)\}`)

// ValidHeaderName accepts only nonempty HTTP field-name tokens.
func ValidHeaderName(s string) bool {
	const token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'*+.^_\x60|~-"
	return s != "" && strings.Trim(s, token) == ""
}

// ReadMethod reports whether a catalog operation may use method.
func ReadMethod(method string) bool { return method == "GET" || method == "HEAD" }

// AuthSpec names the optional credential source. The manifest holds a
// variable name only, never a value.
type AuthSpec struct {
	Type     string `json:"type"`
	EnvVar   string `json:"env_var,omitempty"`
	Optional bool   `json:"optional,omitempty"`
	Notes    string `json:"notes,omitempty"`
}

// Validate enforces the v0.2 auth allowlist: none; bearer with optional
// GITHUB_TOKEN; user_agent with SEC_EDGAR_USER_AGENT.
func (a AuthSpec) Validate() error {
	switch a.Type {
	case AuthNone:
		if a.EnvVar != "" {
			return fmt.Errorf("auth none must not name a variable")
		}
	case AuthBearer:
		if a.EnvVar != EnvGitHubToken || !a.Optional {
			return fmt.Errorf("bearer auth must be optional and use %s", EnvGitHubToken)
		}
	case AuthUserAgent:
		if a.EnvVar != EnvSECUserAgent {
			return fmt.Errorf("user_agent auth must use %s", EnvSECUserAgent)
		}
	default:
		return fmt.Errorf("unsupported auth type %q", a.Type)
	}
	return nil
}

// Required reports whether a run must fail with ExitConfig when the variable
// is unset.
func (a AuthSpec) Required() bool { return a.Type != AuthNone && !a.Optional }

// OperationSpec describes one read-only HTTP operation. ProviderID must
// identify the enclosing provider and Origin must equal one of its
// AllowedOrigins. Path uses {name} placeholders.
type OperationSpec struct {
	ID          string          `json:"id"`
	ProviderID  string          `json:"provider_id"`
	Name        string          `json:"name"`
	Summary     string          `json:"summary,omitempty"`
	Description string          `json:"description,omitempty"`
	Aliases     []string        `json:"aliases,omitempty"`
	Category    string          `json:"category,omitempty"`
	Tags        []string        `json:"tags,omitempty"`
	Method      string          `json:"method"` // GET or HEAD
	Origin      string          `json:"origin"`
	Path        string          `json:"path"`
	Params      []ParamSpec     `json:"params,omitempty"`
	Pagination  *PaginationSpec `json:"pagination,omitempty"`
	Privacy     PrivacySpec     `json:"privacy"`
	Output      OutputSpec      `json:"output"`
	Examples    []ExampleSpec   `json:"examples,omitempty"`
	ReadOnly    bool            `json:"read_only"` // must be true
}

// ParamSpec binds a JSON value to a path or query parameter. Sensitive values
// are redacted wherever a request is displayed.
type ParamSpec struct {
	Name        string   `json:"name"`
	In          string   `json:"in"` // path or query
	Type        string   `json:"type"`
	Required    bool     `json:"required,omitempty"`
	Default     any      `json:"default,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	Description string   `json:"description,omitempty"`
	Example     any      `json:"example,omitempty"`
	EncodeSlash bool     `json:"encode_slash,omitempty"`
	Sensitive   bool     `json:"sensitive,omitempty"`
}

// PaginationSpec describes page or offset traversal. ItemsPath is a dot path
// into the JSON response; an empty page ends traversal.
type PaginationSpec struct {
	Style           string `json:"style"` // page or offset
	ParamName       string `json:"param_name,omitempty"`
	LimitParam      string `json:"limit_param,omitempty"`
	ItemsPath       string `json:"items_path,omitempty"`
	MaxPagesDefault int    `json:"max_pages_default,omitempty"`
}

// PrivacySpec discloses what leaves the machine.
type PrivacySpec struct {
	DataSent        []string `json:"data_sent"`
	RetentionDocURL string   `json:"retention_doc_url,omitempty"`
	Notes           string   `json:"notes,omitempty"`
}

// OutputSpec selects a response subtree and its default presentation.
type OutputSpec struct {
	ExtractPath   string   `json:"extract_path,omitempty"`
	DefaultFields []string `json:"default_fields,omitempty"`
	TableColumns  []string `json:"table_columns,omitempty"`
}

// ExampleSpec pairs sample arguments with a command using public values.
type ExampleSpec struct {
	Title string         `json:"title"`
	Args  map[string]any `json:"args,omitempty"`
	CLI   string         `json:"cli,omitempty"`
}

// RateLimitSpec records the provider's documented request limit.
type RateLimitSpec struct {
	RequestsPerMinute int    `json:"requests_per_minute"`
	Notes             string `json:"notes,omitempty"`
}
