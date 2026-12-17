// Package output renders wirecall results for people and for machines.
//
// Human formats (table) use restrained ANSI styling that honors NO_COLOR and
// TERM=dumb. Machine formats (json, jsonl, compact) never contain escape codes
// and are stable for scripts and agents.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chrisblaschke/wirecall/internal/config"
)

// Supported values for --format.
const (
	FormatAuto    = "auto"
	FormatTable   = "table"
	FormatJSON    = "json"
	FormatJSONL   = "jsonl"
	FormatCompact = "compact"
	FormatCSV     = "csv"
	FormatMD      = "md"
)

// Formats lists the accepted --format values in documentation order.
var Formats = []string{FormatAuto, FormatTable, FormatJSON, FormatJSONL, FormatCompact, FormatCSV, FormatMD}

// DefaultWidth is used when the terminal width is unknown.
const DefaultWidth = 100

// Formatter renders values in one resolved format. Format is never "auto"
// after New: auto becomes table on a TTY and json when piped.
type Formatter struct {
	Format string
	IsTTY  bool
	Color  bool
	Width  int
	Stderr io.Writer
	Fields []string
}

// New resolves format for the given output stream. Color is enabled only on a
// TTY when NO_COLOR is unset or empty and TERM is not "dumb".
func New(format string, isTTY bool, env config.Env) (*Formatter, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	switch f {
	case "", FormatAuto:
		f = FormatJSON
		if isTTY {
			f = FormatTable
		}
	case FormatTable, FormatJSON, FormatJSONL, FormatCompact, FormatCSV, FormatMD:
	default:
		return nil, fmt.Errorf("unknown output format %q (want %s)", format, strings.Join(Formats, ", "))
	}
	return &Formatter{Format: f, IsTTY: isTTY, Color: isTTY && env.Color() && f == FormatTable, Stderr: os.Stderr, Width: DefaultWidth}, nil
}

func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && isTerminal(f.Fd())
}

// Safe strips terminal controls from untrusted data before styling.
func Safe(s string) string {
	return EscapeBidi(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return '�'
		}
		return r
	}, s))
}

// ANSI SGR codes used by the human renderers.
const (
	sgrBold   = "1"
	sgrDim    = "2"
	sgrRed    = "31"
	sgrGreen  = "32"
	sgrYellow = "33"
	sgrCyan   = "36"
)

func paint(on bool, code, s string) string {
	if !on || code == "" || s == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (f *Formatter) paint(code, s string) string { return paint(f.Color, code, s) }
func (f *Formatter) bold(s string) string        { return f.paint(sgrBold, s) }
func (f *Formatter) dim(s string) string         { return f.paint(sgrDim, s) }

func bidiControl(r rune) bool { return r >= 0x061c && unicode.Is(unicode.Bidi_Control, r) }

// EscapeBidi makes direction changes visible without changing JSON values.
func EscapeBidi(s string) string {
	if !strings.ContainsFunc(s, bidiControl) {
		return s
	}
	var out strings.Builder
	for _, r := range s {
		if bidiControl(r) {
			fmt.Fprintf(&out, "\\u%04x", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

// errWriter remembers the first write error so renderers stay linear.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err == nil {
		_, e.err = io.WriteString(e.w, EscapeBidi(fmt.Sprintf(format, args...)))
	}
}

func (e *errWriter) println(parts ...string) {
	if e.err == nil {
		_, e.err = io.WriteString(e.w, EscapeBidi(strings.Join(parts, ""))+"\n")
	}
}

// marshal encodes without HTML escaping so URLs and & stay readable.
func marshal(v any, indent bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if bytes.ContainsFunc(buf.Bytes(), bidiControl) {
		return []byte(EscapeBidi(buf.String())), nil
	}
	return buf.Bytes(), nil
}

// writeJSON writes one value: indented for json, one line otherwise.
func (f *Formatter) writeJSON(w io.Writer, v any) error {
	return WriteJSON(w, v, f.Format == FormatJSON)
}

// WriteJSON emits one newline-terminated value with visible bidi escapes.
func WriteJSON(w io.Writer, v any, indent bool) error {
	b, err := marshal(v, indent)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// writeLines writes one compact JSON value per line.
func writeLines[T any](w io.Writer, items []T) error {
	for _, item := range items {
		if err := WriteJSON(w, item, false); err != nil {
			return err
		}
	}
	return nil
}

func compactJSON(v any) string {
	b, err := marshal(v, false)
	if err != nil {
		return fmt.Sprint(v)
	}
	return strings.TrimSuffix(string(b), "\n")
}

// textWidth counts display cells, ignoring ANSI escapes. Wide East Asian
// characters count as one cell, which is acceptable for catalog text.
func textWidth(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b {
			j := i + 1
			if j < len(s) && s[j] == '[' {
				j++
				for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
					j++
				}
			}
			i = j + 1
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		n++
	}
	return n
}

// truncate shortens plain text to w cells, ending with an ellipsis.
func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= w {
		return s
	}
	r := []rune(s)
	if w == 1 {
		return "…"
	}
	return string(r[:w-1]) + "…"
}

func pad(s string, w int) string {
	if d := w - textWidth(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

// oneLine collapses whitespace so provider text can't break table rows.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
