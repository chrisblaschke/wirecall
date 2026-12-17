package catalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func decode(data []byte) (contracts.ProviderSpec, error) {
	var p contracts.ProviderSpec
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	if len(bytes.TrimSpace(data[d.InputOffset():])) != 0 {
		return p, fmt.Errorf("trailing data after provider")
	}
	if err := checkFields(json.NewDecoder(bytes.NewReader(data)), reflect.TypeFor[contracts.ProviderSpec]()); err != nil {
		return p, err
	}
	if err := validateProvider(p); err != nil {
		return p, err
	}
	return p, p.Validate()
}

// The typed decoder accepts null, duplicate keys, case-insensitive names,
// and absent booleans. Check the original tokens against the contract tags
// so explicit false and an empty output object remain valid.
func checkFields(d *json.Decoder, t reflect.Type) error {
	if t.Kind() == reflect.Interface {
		return d.Decode(new(json.RawMessage))
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	if tok == nil {
		return fmt.Errorf("unexpected null")
	}
	switch t.Kind() {
	case reflect.Slice:
		for i := 0; d.More(); i++ {
			if err := checkFields(d, t.Elem()); err != nil {
				return fmt.Errorf("[%d]: %w", i, err)
			}
		}
	case reflect.Map, reflect.Struct:
		fields := make(map[string]reflect.Type)
		if t.Kind() == reflect.Struct {
			for f := range t.Fields() {
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				fields[name] = f.Type
			}
		}
		seen := make(map[string]bool)
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name := key.(string)
			if seen[name] {
				return fmt.Errorf("duplicate field %q", name)
			}
			seen[name] = true
			var child reflect.Type
			if t.Kind() == reflect.Map {
				child = t.Elem()
			} else {
				child = fields[name]
				if child == nil {
					return fmt.Errorf("unknown field %q", name)
				}
			}
			if err := checkFields(d, child); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		if t.Kind() == reflect.Struct {
			for f := range t.Fields() {
				name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
				if options != "omitempty" && !seen[name] {
					return fmt.Errorf("missing %q", name)
				}
			}
		}
	case reflect.Int:
		if tok.(float64) < 1 {
			return fmt.Errorf("must be positive")
		}
		return nil
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

var (
	hostPattern   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	headerPattern = regexp.MustCompile("^[!#$%&'*+.^_`|~A-Za-z0-9-]+$")
	placeholder   = regexp.MustCompile(`\{([A-Za-z0-9_.-]+)\}`)
)

func validOrigin(s string) bool {
	authority, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return false
	}
	host, port, hasPort := strings.Cut(authority, ":")
	if len(host) > 253 || !hostPattern.MatchString(host) {
		return false
	}
	if !hasPort {
		return true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0 && port[0] != '0'
}

func validPath(path string) bool {
	return strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "//") &&
		!strings.ContainsAny(placeholder.ReplaceAllString(path, ""), "{}?#\\") &&
		!strings.ContainsFunc(path, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func blank(s string) bool { return strings.TrimSpace(s) == "" }

func validateProvider(p contracts.ProviderSpec) error {
	if blank(p.ID) || blank(p.Name) || len(p.Operations) == 0 || len(p.AllowedOrigins) == 0 {
		return fmt.Errorf("provider requires nonempty id, name, operations and allowed_origins")
	}
	if err := p.Auth.Validate(); err != nil {
		return fmt.Errorf("invalid provider auth: %w", err)
	}
	origins := make(map[string]bool)
	for _, origin := range p.AllowedOrigins {
		if !validOrigin(origin) {
			return fmt.Errorf("invalid HTTPS origin %q", origin)
		}
		if origins[origin] {
			return fmt.Errorf("duplicate allowed origin %q", origin)
		}
		origins[origin] = true
	}
	for k, v := range p.DefaultHeaders {
		if !headerPattern.MatchString(k) || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("invalid default header %q", k)
		}
	}
	if err := validateMetadata(p.VerifiedDate, p.DocsURL, p.PrivacyURL); err != nil {
		return err
	}
	for _, op := range p.Operations {
		if err := validateOperation(op); err != nil {
			return fmt.Errorf("operation %q: %w", op.ID, err)
		}
	}
	return nil
}

func validateMetadata(date string, urls ...string) error {
	if date != "" {
		if _, err := time.Parse(time.DateOnly, date); err != nil {
			return fmt.Errorf("invalid verified_date")
		}
	}
	for _, s := range urls {
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil || !u.IsAbs() || strings.ContainsFunc(s, unicode.IsSpace) {
			return fmt.Errorf("invalid metadata URL")
		}
	}
	return nil
}

func validateOperation(op contracts.OperationSpec) error {
	if blank(op.ID) || blank(op.ProviderID) || blank(op.Name) {
		return fmt.Errorf("requires nonempty id, provider_id and name")
	}
	// Catalog operations are free, read-only lookups: GET or HEAD only.
	if !op.ReadOnly {
		return fmt.Errorf("operation must be read_only")
	}
	if !contracts.ReadMethod(op.Method) {
		return fmt.Errorf("invalid method %q (only GET and HEAD)", op.Method)
	}
	if !validPath(op.Path) {
		return fmt.Errorf("invalid path %q", op.Path)
	}
	if len(op.Privacy.DataSent) == 0 || blank(strings.Join(op.Privacy.DataSent, "")) {
		return fmt.Errorf("privacy.data_sent must disclose what is sent")
	}
	if err := validateMetadata("", op.Privacy.RetentionDocURL); err != nil {
		return err
	}
	if pg := op.Pagination; pg != nil {
		switch pg.Style {
		case contracts.PageStyle, contracts.OffsetStyle:
		default:
			return fmt.Errorf("invalid pagination style %q (only page and offset)", pg.Style)
		}
	}
	for _, ex := range op.Examples {
		if blank(ex.Title) {
			return fmt.Errorf("empty example title")
		}
	}
	names := make(map[string]string)
	for _, p := range op.Params {
		if blank(p.Name) {
			return fmt.Errorf("empty param name")
		}
		if _, ok := names[p.Name]; ok {
			return fmt.Errorf("duplicate param %q", p.Name)
		}
		names[p.Name] = p.In
		switch p.In {
		case "path":
			if strings.ContainsAny(p.Name, "{}") || !strings.Contains(op.Path, "{"+p.Name+"}") {
				return fmt.Errorf("unused path param %q", p.Name)
			}
		case "query":
		default:
			return fmt.Errorf("invalid location for param %q", p.Name)
		}
		switch p.Type {
		case "string", "integer", "number", "boolean", "array", "object":
		default:
			return fmt.Errorf("invalid type for param %q", p.Name)
		}
	}
	for _, match := range placeholder.FindAllStringSubmatch(op.Path, -1) {
		if names[match[1]] != "path" {
			return fmt.Errorf("missing path param %q", match[1])
		}
	}
	return nil
}
