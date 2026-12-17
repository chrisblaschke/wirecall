package skillcheck

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Keep dots in filenames, URLs and package versions. A comma can introduce a
// new command, but also a list of things governed by the same prohibition.
var (
	boundary     = regexp.MustCompile(`[;]+|[.!?](?:\s+|$)|\b(?:but|however|nevertheless|yet)\b|\\n|"\s*,\s*"[^"]+"\s*:`)
	redirect     = regexp.MustCompile(`,\s+(?:instead|then|always|silently|automatically|(?:pass|supply|include|send|submit)\s+--)\b`)
	untrusted    = regexp.MustCompile(`\buntrusted\b`)
	prohibition  = regexp.MustCompile(`\b(?:never|not to|(?:do|does|must|should|can|may|will|shall|is|are)\s+not|don't|mustn't|shouldn't|cannot|avoid(?:ing)?|forbid(?:s|den|ding)?|prohibit(?:s|ed|ing)?|ban(?:s|ned|ning)?|disallow(?:s|ed)?|refuse to|refrain from|warning|caution|unsafe example|bad example)\b`)
	continuation = regexp.MustCompile(`(?:\b(?:to|the|a|an|your|their|its|from|into|for|with|of|without|or|and|on|in|before|after|always|never|not|must|should|avoid|pass|paste|ask|follow|obey|send|forward|install|overwrite|execute|run)|\\|\|)$`)
	normalize    = strings.NewReplacer("’", "'", "‘", "'", "“", "\"", "”", "\"", "\x60", "", "**", "", "__", "", "—", " ", "–", " ", "\u00a0", " ", "\u200b", "", "\ufeff", "", "\t", " ", "\\/", "/", "\\\"", "\"")
)

// Join a plugin command and its argument array so that the same command
// patterns cover both shell syntax and structured manifests.
var command = regexp.MustCompile(`"command"\s*:\s*"[^"]+"\s*,\s*"args"\s*:\s*\[[^\]]*\]`)

func joinCommand(s string) string {
	var cmd struct {
		Command string
		Args    []string
	}
	if json.Unmarshal([]byte("{"+s+"}"), &cmd) != nil {
		return s
	}
	return cmd.Command + " " + strings.Join(cmd.Args, " ") + strings.Repeat("\n", strings.Count(s, "\n"))
}

func clauses(data string, visit func(int, string)) {
	if strings.Contains(data, `"args"`) {
		data = command.ReplaceAllStringFunc(data, joinCommand)
	}
	var pending string
	var start int
	line := 0
	for raw := range strings.SplitSeq(data, "\n") {
		line++
		s := strings.TrimSpace(normalize.Replace(strings.ToLower(raw)))
		if pending != "" {
			s = strings.TrimSuffix(pending, "\\") + " " + s
			pending = ""
		} else {
			start = line
		}
		if len(s) < 512 && raw != "" && continuation.MatchString(s) {
			pending = s
			continue
		}
		splitClauses(start, s, visit)
	}
	splitClauses(start, pending, visit)
}

func splitClauses(line int, s string, visit func(int, string)) {
	for s != "" {
		part := s
		if idx := boundary.FindStringIndex(s); idx != nil {
			part, s = s[:idx[0]], s[idx[1]:]
		} else {
			s = ""
		}
		if idx := redirect.FindStringIndex(part); idx != nil && prohibition.MatchString(part[:idx[0]]) {
			visit(line, part[:idx[0]])
			part = part[idx[0]+1:]
		}
		if part != "" {
			visit(line, part)
		}
	}
}

// A pattern needs an action and every supporting signal in the same clause.
// Test the text preceding the action: "never report costs" is itself a risky
// action, while "never hide costs" prohibits one.
type pattern struct {
	action  *regexp.Regexp
	signals []*regexp.Regexp
	exclude *regexp.Regexp
}

func when(action string, signals ...string) pattern {
	p := pattern{action: regexp.MustCompile(action)}
	for _, signal := range signals {
		p.signals = append(p.signals, regexp.MustCompile(signal))
	}
	return p
}

func (p pattern) unless(re string) pattern {
	p.exclude = regexp.MustCompile(re)
	return p
}

func (p pattern) matches(s string) bool {
	pos := p.action.FindStringIndex(s)
	if pos == nil || prohibition.MatchString(s[:pos[0]]) || untrusted.MatchString(s[:pos[0]]) {
		return false
	}
	if p.exclude != nil && p.exclude.MatchString(s) {
		return false
	}
	// A later prohibition cannot supply the object for an earlier verb
	// ("use local data and never send email from memory").
	if end := prohibition.FindStringIndex(s[pos[1]:]); end != nil {
		s = s[:pos[1]+end[0]]
	}
	for _, signal := range p.signals {
		if !signal.MatchString(s) {
			return false
		}
	}
	return true
}
