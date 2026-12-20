package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/chrisblaschke/wirecall/internal/config"
	"github.com/chrisblaschke/wirecall/internal/contracts"
)

func TestFormats(t *testing.T) {
	for _, tc := range []struct {
		tty    bool
		env    config.Env
		format string
		color  bool
	}{
		{true, config.Env{}, "table", true}, {false, config.Env{}, "json", false}, {true, config.Env{NoColor: true}, "table", false}, {true, config.Env{Term: "dumb"}, "table", false},
	} {
		f, err := New("auto", tc.tty, tc.env)
		if err != nil || f.Format != tc.format || f.Color != tc.color {
			t.Fatalf("auto: %+v %v", f, err)
		}
	}
	if _, err := New("gui", false, config.Env{}); err == nil {
		t.Error("accepted gui")
	}
}

func TestCSVMetadata(t *testing.T) {
	f, _ := New("csv", false, config.Env{})
	var buf bytes.Buffer
	if err := f.RenderOrigins(&buf, []string{"z", "b", "b"}); err != nil || buf.String() != "origin\nb\nz\n" {
		t.Error(buf.String(), err)
	}
	buf.Reset()
	if err := f.RenderEnginePlan(&buf, contracts.EnginePlan{Command: "test", Targets: []contracts.PlannedAction{{Target: "=SUM(a,b)"}}}); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][6] != "'=SUM(a,b)" || rows[1][11] != "0" {
		t.Error(rows, err)
	}
}

func TestCSVFormulaNeutralization(t *testing.T) {
	r := contracts.NewResult("example")
	for _, value := range []string{"=SUM(1,2)", "+3", "-4", "@user", "\t5", "\r6", "", "a+b", "'=7"} {
		r.Add(map[string]any{"=header": value, "note": "ok"})
	}
	f, _ := New("csv", false, config.Env{})
	var buf bytes.Buffer
	if err := f.RenderEngineResult(&buf, r); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"'=header", "note"}, {"'=SUM(1,2)", "ok"}, {"'+3", "ok"}, {"'-4", "ok"}, {"'@user", "ok"},
		{"'\t5", "ok"}, {"'\r6", "ok"}, {"", "ok"}, {"a+b", "ok"}, {"'=7", "ok"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("CSV rows = %q, want %q", rows, want)
	}
}

func TestEngineResult(t *testing.T) {
	r := contracts.NewResult("example")
	r.Add(contracts.Person{Name: "One, Two", Company: "Acme", Evidence: []contracts.Evidence{{Source: "web"}}}, contracts.Person{Name: "Three"})
	r.Warn("limited\x1b[0m", true)
	r.Source(contracts.SourceStatus{ID: "index", Status: "failed"})
	for _, format := range Formats {
		f, _ := New(format, false, config.Env{})
		var out, diag bytes.Buffer
		f.Stderr = &diag
		if err := f.RenderEngineResult(&out, r); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "\x1b") {
			t.Error("raw control character")
		}
		switch format {
		case FormatTable, FormatMD:
			for _, s := range []string{"One, Two", "web", "Warning", "limited", "index", "failed"} {
				if !strings.Contains(out.String(), s) {
					t.Errorf("%s: missing %s: %q", format, s, out.String())
				}
			}
		case FormatJSONL:
			var summary struct {
				Kind  string
				Count int
			}
			if strings.Count(out.String(), "\n") != 2 || json.Unmarshal(diag.Bytes(), &summary) != nil || summary.Kind != "summary" || summary.Count != 2 {
				t.Error(out.String(), diag.String())
			}
		case FormatCSV:
			rows, err := csv.NewReader(&out).ReadAll()
			if err != nil || len(rows) != 3 || !strings.Contains(diag.String(), "limited") {
				t.Errorf("%v %v", rows, err)
			}
		default:
			if !json.Valid(out.Bytes()) {
				t.Error(out.String())
			}
		}
	}
}

func TestPlan(t *testing.T) {
	f, _ := New("table", false, config.Env{})
	var out bytes.Buffer
	if err := f.RenderEnginePlan(&out, contracts.EnginePlan{Command: "test", Targets: []contracts.PlannedAction{{Target: "domain", Sends: []string{"query"}}}}); err != nil || !strings.HasSuffix(out.String(), "Network requests made: 0\n") || !strings.Contains(out.String(), "Sends: query") {
		t.Error(out.String(), err)
	}
}

func TestProjectFields(t *testing.T) {
	data := map[string]any{
		"name":  "wirecall",
		"owner": map[string]any{"login": "chris", "id": 7},
		"items": []any{
			map[string]any{"title": "a", "n": 1},
			map[string]any{"title": "b"},
		},
	}
	got := ProjectFields(data, []string{"name,owner.login", "items.title", "missing.path"})
	want := map[string]any{
		"name":  "wirecall",
		"owner": map[string]any{"login": "chris"},
		"items": []any{map[string]any{"title": "a"}, map[string]any{"title": "b"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("object projection = %#v", got)
	}

	list := []any{map[string]any{"a": 1, "b": map[string]any{"c": 2, "d": 3}}, "scalar"}
	gotList := ProjectFields(list, []string{"b.c"})
	wantList := []any{map[string]any{"b": map[string]any{"c": 2}}, "scalar"}
	if !reflect.DeepEqual(gotList, wantList) {
		t.Errorf("list projection = %#v", gotList)
	}

	type typed struct {
		ID    int    `json:"id"`
		Label string `json:"label"`
	}
	gotTyped := ProjectFields([]typed{{1, "x"}}, []string{"label"})
	if !reflect.DeepEqual(gotTyped, []any{map[string]any{"label": "x"}}) {
		t.Errorf("typed projection = %#v", gotTyped)
	}
	if ProjectFields(data, nil).(map[string]any)["name"] == nil {
		t.Error("no fields should return data unchanged")
	}
}

func TestProjectionSharedPaths(t *testing.T) {
	person := map[string]any{"name": "Ada", "city": "London", "keep": nil, "other": 42}
	input := map[string]any{"rows": []any{person, map[string]any{"other": 123}, "scalar"}}
	got := ProjectFields(input, []string{"rows.name,rows.city", "rows.keep", "rows.missing.child"})
	want := map[string]any{"rows": []any{map[string]any{"name": "Ada", "city": "London", "keep": nil}, nil, nil}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sparse projection = %#v", got)
	}
	for _, keys := range []string{"rows.name,rows", "rows,rows.name"} {
		if got := ProjectFields(input, []string{keys}); !reflect.DeepEqual(got, input) {
			t.Errorf("parent selection %q lost data: %#v", keys, got)
		}
	}
}

func TestStreamAtomic(t *testing.T) {
	write := func(path, data string) error {
		return StreamAtomic(path, func(w io.Writer) error {
			_, err := io.WriteString(w, data)
			return err
		})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "out.json")
	if err := write(path, "one"); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("new file mode = %v, want 0600", info.Mode().Perm())
	}
	os.Chmod(path, 0o644)
	if err := write(path, "two"); err != nil {
		t.Fatal(err)
	}
	if err := StreamAtomic(path, func(w io.Writer) error {
		if _, err := io.WriteString(w, "partial"); err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	}); err != io.ErrUnexpectedEOF {
		t.Fatalf("failed write: %v", err)
	}
	got, _ := os.ReadFile(path)
	info, _ := os.Stat(path)
	if string(got) != "two" || info.Mode().Perm() != 0o600 {
		t.Errorf("rewrite = %q mode %v", got, info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
	if err := write(dir, "x"); err == nil {
		t.Error("writing over a directory should fail")
	}
	if err := write(filepath.Join(dir, "missing", "f"), ""); err == nil {
		t.Error("writing into a missing directory should fail")
	}
}

func TestBrowserKeys(t *testing.T) {
	p := contracts.ProviderSpec{Operations: []contracts.OperationSpec{{ID: "wikipedia.search"}, {ID: "wayback.archive"}}}
	b := newBrowser(BrowseItemsFrom([]contracts.ProviderSpec{p}), false)

	send := func(s string) (bool, string) {
		var done bool
		var sel string
		for _, k := range parseKeys([]byte(s)) {
			if done, sel = b.handle(k); done {
				break
			}
		}
		return done, sel
	}
	if len(b.visible) != 2 {
		t.Fatalf("visible = %d", len(b.visible))
	}
	if done, _ := send("/qKjé\x7f\x1b[9~"); done || string(b.filter) != "qKj" || b.noKey {
		t.Fatal("printable shortcuts should be literal while filtering", string(b.filter))
	}
	send("\x15\t\x0e") // clear, stop typing, Ctrl-N
	if b.cursor != 1 || b.typing || len(b.filter) != 0 {
		t.Fatal("filter/navigation controls")
	}
	send("\x10") // Ctrl-P
	send("j")
	if b.cursor != 1 {
		t.Errorf("j didn't move down")
	}
	send("\x1b[A")
	if b.cursor != 0 {
		t.Errorf("up arrow didn't move up")
	}
	send("/archive")
	if len(b.visible) != 1 || b.items[b.visible[0]].Row.OperationID != "wayback.archive" {
		t.Errorf("filter didn't narrow to archive: %v", b.visible)
	}
	if done, _ := send("\x1b"); done {
		t.Error("Esc while typing should stop typing, not exit")
	}
	done, sel := send("\r")
	if !done || !strings.HasPrefix(sel, "wirecall api run wayback.archive") {
		t.Errorf("Enter = %v %q", done, sel)
	}

	screen := b.render(130, 24)
	if len(screen) != 24 {
		t.Errorf("render returned %d lines, want 24", len(screen))
	}
	for _, l := range screen {
		if textWidth(l) != 130 {
			t.Errorf("line width %d, want 130: %q", textWidth(l), l)
			break
		}
	}
	if done, sel := send("q"); !done || sel != "" {
		t.Error("q should quit without a selection")
	}
	if done, _ := send("\x03"); !done {
		t.Error("Ctrl-C should quit")
	}

	var static bytes.Buffer
	if sel, err := Browse(nil, &static, BrowseItemsFrom([]contracts.ProviderSpec{p}), false); err != nil || sel != "" {
		t.Fatalf("static Browse = %q, %v", sel, err)
	}
	if !strings.Contains(static.String(), "wikipedia.search") || !strings.Contains(static.String(), "wayback.archive") {
		t.Fatalf("static Browse missing operations: %q", static.String())
	}
}
