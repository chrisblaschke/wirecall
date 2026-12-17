package output

import (
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// BrowseItem is one operation in the interactive catalog browser.
type BrowseItem struct {
	Row          SearchRow
	ProviderName string
	Tags         []string
	URL          string // method-free endpoint: origin + path template
	Auth         string // Auth type and environment name, never a secret
	CLI          string // runnable command printed on Enter
}

// BrowseItemsFrom flattens providers into browser items in catalog order.
func BrowseItemsFrom(providers []contracts.ProviderSpec) []BrowseItem {
	var items []BrowseItem
	for _, p := range providers {
		for _, op := range p.Operations {
			tags := append(append([]string(nil), p.Tags...), op.Tags...)
			tags = append(tags, op.Aliases...)
			items = append(items, BrowseItem{
				Row:          RowFor(p, op),
				ProviderName: p.Name,
				Tags:         tags,
				URL:          op.Origin + op.Path,
				Auth:         strings.TrimSpace(p.Auth.Type + " " + p.Auth.EnvVar),
				CLI:          ExampleCommand(op),
			})
		}
	}
	return items
}

// Browse runs the interactive catalog browser when in is a terminal and
// returns the command chosen with Enter (also printed to out). Otherwise it
// prints the catalog as a table and returns immediately.
//
// Keys: / filter (type, then Enter to run or Esc to stop typing), ↑/↓ or j/k
// move, K no configuration, Enter print command, q/Esc/Ctrl-C quit.
func Browse(in *os.File, out io.Writer, items []BrowseItem, color bool) (selectedCLI string, err error) {
	if in == nil || !isTerminal(in.Fd()) {
		return "", browseStatic(out, items)
	}
	restore, err := makeRaw(in.Fd())
	if err != nil {
		return "", browseStatic(out, items)
	}
	sizeFd := in.Fd()
	if f, ok := out.(*os.File); ok && isTerminal(f.Fd()) {
		sizeFd = f.Fd()
	}

	restored := false
	cleanup := func() {
		if !restored {
			restored = true
			io.WriteString(out, "\x1b[?25h\x1b[?1049l")
			restore()
		}
	}
	defer cleanup()
	io.WriteString(out, "\x1b[?1049h\x1b[?25l")

	sigs := make(chan os.Signal, 1)
	watch := stopSignals()
	if resizeSignal != nil {
		watch = append(watch, resizeSignal)
	}
	signal.Notify(sigs, watch...)
	defer signal.Stop(sigs)

	type chunk struct {
		b   []byte
		err error
	}
	reads := make(chan chunk)
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		for {
			buf := make([]byte, 256)
			n, err := in.Read(buf)
			select {
			case reads <- chunk{buf[:n], err}:
			case <-quit:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	b := newBrowser(items, color)
	for {
		w, h, ok := termSize(sizeFd)
		if !ok {
			w, h = DefaultWidth, 30
		}
		io.WriteString(out, "\x1b[H"+strings.Join(b.render(w, h), "\x1b[K\r\n")+"\x1b[K\x1b[J")
		select {
		case sig := <-sigs:
			if sig == resizeSignal {
				continue
			}
			return "", nil
		case c := <-reads:
			if c.err != nil {
				if c.err == io.EOF {
					return "", nil
				}
				return "", c.err
			}
			for _, k := range parseKeys(c.b) {
				if done, sel := b.handle(k); done {
					cleanup()
					if sel != "" {
						_, err = io.WriteString(out, sel+"\n")
					}
					return sel, err
				}
			}
		}
	}
}

func browseStatic(out io.Writer, items []BrowseItem) error {
	ew := &errWriter{w: out}
	ew.printf("api browse · %d results\n", len(items))
	if len(items) == 0 {
		return ew.err
	}
	opW := len("OPERATION")
	for _, it := range items {
		opW = max(opW, min(36, textWidth(Safe(it.Row.OperationID))))
	}
	sumW := max(20, DefaultWidth-opW-2)
	ew.println(pad("OPERATION", opW), "  ", "SUMMARY")
	for _, it := range items {
		op := truncate(Safe(oneLine(it.Row.OperationID)), opW)
		sum := truncate(Safe(oneLine(it.Row.Summary)), sumW)
		ew.println(pad(op, opW), "  ", sum)
	}
	return ew.err
}

type keyKind int

const (
	keyRune keyKind = iota
	keyUp
	keyDown
	keyPageUp
	keyPageDown
	keyHome
	keyEnd
	keyEnter
	keyEsc
	keyBackspace
	keyTab
	keyCtrlC
	keyCtrlU
	keyUnknown
)

type key struct {
	kind keyKind
	r    rune
}

var csiKeys = map[string]keyKind{
	"A": keyUp, "B": keyDown, "5~": keyPageUp, "6~": keyPageDown,
	"H": keyHome, "1~": keyHome, "7~": keyHome,
	"F": keyEnd, "4~": keyEnd, "8~": keyEnd,
}

var ctrlKeys = map[byte]keyKind{
	'\r': keyEnter, '\n': keyEnter, 0x7f: keyBackspace, 0x08: keyBackspace,
	'\t': keyTab, 0x03: keyCtrlC, 0x15: keyCtrlU, 0x0e: keyDown, 0x10: keyUp,
}

// parseKeys decodes one read from a raw terminal. A lone ESC is the Esc key;
// ESC followed by [ or O starts an arrow or navigation sequence.
func parseKeys(b []byte) []key {
	var keys []key
	for len(b) > 0 {
		c := b[0]
		if c == 0x1b {
			if len(b) == 1 || (b[1] != '[' && b[1] != 'O') {
				keys, b = append(keys, key{kind: keyEsc}), b[1:]
				continue
			}
			end := 2
			for end < len(b) && (b[end] < 0x40 || b[end] > 0x7e) {
				end++
			}
			if end >= len(b) {
				return append(keys, key{kind: keyUnknown})
			}
			k, ok := csiKeys[string(b[2:end+1])]
			if !ok {
				k = keyUnknown
			}
			keys, b = append(keys, key{kind: k}), b[end+1:]
			continue
		}
		if k, ok := ctrlKeys[c]; ok {
			keys, b = append(keys, key{kind: k}), b[1:]
			continue
		}
		if c < 0x20 {
			keys, b = append(keys, key{kind: keyUnknown}), b[1:]
			continue
		}
		r, size := utf8.DecodeRune(b)
		keys, b = append(keys, key{kind: keyRune, r: r}), b[size:]
	}
	return keys
}

// browser is the terminal-independent state of Browse.
type browser struct {
	items   []BrowseItem
	hay     []string
	filter  []rune
	typing  bool
	noKey   bool
	visible []int
	cursor  int
	offset  int
	color   bool
}

func newBrowser(items []BrowseItem, color bool) *browser {
	b := &browser{items: items, color: color, hay: make([]string, len(items))}
	for i, it := range items {
		r := it.Row
		b.hay[i] = strings.ToLower(strings.Join([]string{
			r.OperationID, r.ProviderID, it.ProviderName,
			r.Name, r.Summary, r.Category, strings.Join(it.Tags, " "),
		}, " "))
	}
	b.refresh()
	return b
}

func (b *browser) refresh() {
	terms := strings.Fields(strings.ToLower(string(b.filter)))
	b.visible = b.visible[:0]
next:
	for i, it := range b.items {
		if b.noKey && it.Row.Required {
			continue
		}
		for _, t := range terms {
			if !strings.Contains(b.hay[i], t) {
				continue next
			}
		}
		b.visible = append(b.visible, i)
	}
	b.cursor = max(0, min(b.cursor, len(b.visible)-1))
}

func (b *browser) move(d int) {
	b.cursor = max(0, min(b.cursor+d, len(b.visible)-1))
}

// handle applies one key. It returns done when the browser should exit, with
// the selected command or "" for a cancel.
func (b *browser) handle(k key) (done bool, selected string) {
	switch k.kind {
	case keyCtrlC:
		return true, ""
	case keyEnter:
		if len(b.visible) == 0 {
			return false, ""
		}
		return true, b.items[b.visible[b.cursor]].CLI
	case keyUp:
		b.move(-1)
	case keyDown:
		b.move(1)
	case keyPageUp:
		b.move(-10)
	case keyPageDown:
		b.move(10)
	case keyHome:
		b.cursor = 0
	case keyEnd:
		b.move(len(b.visible))
	case keyBackspace:
		if n := len(b.filter); n > 0 {
			b.filter = b.filter[:n-1]
			b.refresh()
		}
	case keyCtrlU:
		b.filter = b.filter[:0]
		b.refresh()
	case keyTab:
		b.typing = false
	case keyEsc:
		if b.typing {
			b.typing = false
			return false, ""
		}
		return true, ""
	case keyRune:
		if b.typing {
			if unicode.IsPrint(k.r) {
				b.filter = append(b.filter, k.r)
				b.refresh()
			}
			return false, ""
		}
		switch k.r {
		case 'q':
			return true, ""
		case '/':
			b.typing = true
		case 'j':
			b.move(1)
		case 'k':
			b.move(-1)
		case 'g':
			b.cursor = 0
		case 'G':
			b.move(len(b.visible))
		case 'K':
			b.noKey = !b.noKey
			b.refresh()
		}
	}
	return false, ""
}

type seg struct{ text, code string }

// line fits styled segments into exactly width cells.
func (b *browser) line(width int, segs ...seg) string {
	var out strings.Builder
	left := width
	for _, s := range segs {
		if left <= 0 {
			break
		}
		t := truncate(s.text, left)
		left -= utf8.RuneCountInString(t)
		out.WriteString(paint(b.color, s.code, t))
	}
	return pad(out.String(), width)
}

func wrap(s string, width int) []string {
	width = max(width, 8)
	var lines []string
	cur := ""
	for _, word := range strings.Fields(s) {
		for utf8.RuneCountInString(word) > width {
			if cur != "" {
				lines, cur = append(lines, cur), ""
			}
			r := []rune(word)
			lines, word = append(lines, string(r[:width])), string(r[width:])
		}
		if cur == "" {
			cur = word
		} else if utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(word) <= width {
			cur += " " + word
		} else {
			lines, cur = append(lines, cur), word
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

// render draws the full screen as exactly height lines of width cells.
func (b *browser) render(width, height int) []string {
	width, height = max(width, 40), max(height, 10)
	lines := make([]string, 0, height)

	toggleCode := sgrDim
	if b.noKey {
		toggleCode = sgrGreen
	}
	lines = append(lines, b.line(width,
		seg{" wirecall api browse ", sgrBold},
		seg{" " + strconv.Itoa(len(b.visible)) + "/" + strconv.Itoa(len(b.items)) + " operations", sgrDim},
		seg{" [K no config]", toggleCode}))
	switch {
	case b.typing:
		lines = append(lines, b.line(width, seg{" / ", sgrCyan}, seg{string(b.filter), ""}, seg{"█", sgrCyan}))
	case len(b.filter) > 0:
		lines = append(lines, b.line(width, seg{" / ", sgrDim}, seg{string(b.filter), ""}, seg{"   press / to edit", sgrDim}))
	default:
		lines = append(lines, b.line(width, seg{" / to filter", sgrDim}))
	}
	rule := b.line(width, seg{strings.Repeat("─", width), sgrDim})
	lines = append(lines, rule)

	footer := b.line(width, seg{" ↑↓/jk move  / filter  K no config  ⏎ print command  q quit", sgrDim})
	body := height - len(lines) - 1

	side := width >= 110
	listW, listH, paneW := width, body, width
	if side {
		listW = width * 11 / 20
		paneW = width - listW - 3
	} else {
		listH = max(3, body-min(10, body/2)-1)
	}
	detail := b.detail(paneW)

	if b.cursor < b.offset {
		b.offset = b.cursor
	}
	if b.cursor >= b.offset+listH {
		b.offset = b.cursor - listH + 1
	}
	list := make([]string, listH)
	for row := range listH {
		i := b.offset + row
		if i >= len(b.visible) {
			if row == 0 && len(b.visible) == 0 {
				list[row] = b.line(listW, seg{"  No matches. Backspace or Ctrl-U clears the filter.", sgrDim})
			} else {
				list[row] = pad("", listW)
			}
			continue
		}
		r := b.items[b.visible[i]].Row
		marker, idCode := "  ", sgrBold
		if i == b.cursor {
			marker, idCode = "› ", "7;"+sgrBold
		}
		list[row] = b.line(listW, seg{marker, sgrCyan}, seg{r.OperationID, idCode}, seg{"  ", ""}, seg{oneLine(r.Summary), sgrDim})
	}

	paneLine := func(row, w int) string {
		if row < len(detail) {
			return pad(detail[row], w)
		}
		return pad("", w)
	}
	if side {
		sep := paint(b.color, sgrDim, " │ ")
		for row := range body {
			lines = append(lines, list[row]+sep+paneLine(row, paneW))
		}
	} else {
		lines = append(lines, list...)
		lines = append(lines, rule)
		for row := range body - listH - 1 {
			lines = append(lines, paneLine(row, width))
		}
	}
	return append(lines, footer)
}

func (b *browser) detail(width int) []string {
	if len(b.visible) == 0 {
		return nil
	}
	it := b.items[b.visible[b.cursor]]
	r := it.Row
	var out []string
	add := func(code, s string) { out = append(out, paint(b.color, code, truncate(s, width))) }
	add(sgrBold, firstNonEmpty(r.Name, r.OperationID))
	if meta := strings.Join(slices.DeleteFunc([]string{it.ProviderName, r.Category}, func(s string) bool { return s == "" }), " · "); meta != "" {
		add(sgrDim, meta)
	}
	for _, l := range wrap(r.Summary, width) {
		add("", l)
	}
	out = append(out, "")
	field := func(label, value string) {
		for i, l := range wrap(value, width-10) {
			prefix := pad("", 10)
			if i == 0 {
				prefix = paint(b.color, sgrDim, pad(label, 10))
			}
			out = append(out, prefix+l)
		}
	}
	field("Endpoint", strings.TrimSpace(r.Method+" "+it.URL))
	field("Auth", it.Auth)
	out = append(out, "", paint(b.color, sgrDim, "Run"))
	cli := []rune(it.CLI)
	for len(cli) > 0 {
		n := min(len(cli), max(8, width-2))
		out = append(out, "  "+paint(b.color, sgrCyan, string(cli[:n])))
		cli = cli[n:]
	}
	return out
}
