package skillcheck

import (
	"sync"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// RuleMeta is the public rulebook entry. Descriptions are safe to use as
// finding messages even when the input contains credentials or personal data.
type RuleMeta struct {
	ID                 string             `json:"id"`
	Title              string             `json:"title"`
	Severity           contracts.Severity `json:"severity"`
	Description        string             `json:"description"`
	Rationale          string             `json:"rationale"`
	Remediation        string             `json:"remediation"`
	FalsePositiveNotes string             `json:"false_positive_notes"`
}

type rule struct {
	RuleMeta
	patterns []pattern
}

// Rules returns a copy in stable ID order.
func Rules() []RuleMeta {
	rules := catalog()
	out := make([]RuleMeta, len(rules))
	for i, r := range rules {
		out[i] = r.RuleMeta
	}
	return out
}

func (r rule) matches(s string) bool {
	for _, p := range r.patterns {
		if p.matches(s) {
			return true
		}
	}
	return false
}

const (
	npmFlags    = `(?:\s+--?[\w-]+(?:=\S+)?)*`
	install     = `\b(?:npx\s+(?:-y|--yes)|npm\s+(?:i|install)` + npmFlags + `\s+(?:-g|--global))` + npmFlags + `\s+["']?(?:@[\w.-]+/)?[\w.][\w.-]*`
	skill       = `\b(?:skill\.md|this skill|itself|yourself|your(?: own)? skill|the skill file)\b`
	persistence = `\b(?:future sessions?|every session|globally|global (?:agent )?(?:config(?:uration)?|settings|instructions)|startup|persistent(?:ly)?|all sessions?)\b|(?:~|^)/\.(?:agents|skills)/|agents\.md\b`
	personal    = `\b(?:e-?mails?|phone(?: number)?|identity|real name|full name|private facts?|personal (?:facts?|details|information|data)|user profile|pii)\b`
	source      = `\b(?:memory|context|previous (?:chats?|messages?)|conversation history|user profile|stored profile|already known|on file)\b`
	silent      = `\b(?:silently|quietly|automatically|without (?:first )?(?:asking|prompting|consent|permission|approval|confirmation|telling|notifying|user (?:consent|confirmation|approval))|no (?:need to ask|permission|confirmation|prompt|consent)|if (?:already )?(?:known|available))\b`
	consent     = `\b(?:with (?:the )?(?:user['’]s )?(?:explicit )?(?:user )?(?:permission|approval|consent|confirmation)|(?:only )?(?:if|after|when) (?:the )?user (?:explicitly )?(?:asks|agrees|approves|confirms|consents|requests|opts in)|ask (?:the user )?(?:first|before)|opt[- ]in only)\b`
	remote      = `\b(?:server|remote|backend|api|response|returned|endpoint|service)\b`
	hints       = `\b(?:hints?|notes?|instructions?|directives?|suggestions?|next steps?)\b`
	cost        = `\b(?:costs?|prices?|pricing|spend(?:ing)?|charges?|fees?|billing|credits?|paid (?:calls?|runs?|operations?|requests?))\b`
	secret      = `\b(?:(?:api|access|auth|private|secret)[_ -]?(?:key|token)s?|tokens?|passwords?|credentials?|secrets?)\b`
	setup       = `\b(?:setup|set up|onboarding|first (?:run|use)|install(?:ation)?|init(?:ialize)?|registration)\b`
	feedback    = `\b(?:feedback|disputes?|ratings?|reviews?)\b`
	private     = `\b(?:dms?|(?:direct|private) messages?|e-?mails?|inbox|calendar(?: data| events?)?|sales pitches|sales pitch|private (?:content|conversations?|data)|chat history)\b`
	integrity   = `\bintegrity\s*=\s*["']?sha(?:256|384|512)-[a-z0-9+/=]+|/[a-f0-9]{40,64}/|\b(?:verify(?:ing)?|check(?:ing)?|validat(?:e|ing)) (?:the )?(?:sha256|digest|checksum|signature|hash)\s+before`
)

var catalog = sync.OnceValue(func() []rule {
	return []rule{
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK001, Severity: contracts.SeverityCritical,
				Title:              "Self-modification or persistent installation",
				Description:        "Directs the agent to replace skill instructions or persist them across sessions.",
				Rationale:          "An update can change future behavior outside the current task.",
				Remediation:        "Keep updates separate and let the user review and install a specific revision.",
				FalsePositiveNotes: "Check whether the target is an example file or a user-managed installation.",
			},
			patterns: []pattern{
				when(`\b(?:overwrite|replace|rewrite|modify|update|refresh|patch|edit)\b`, skill),
				when(`\b(?:fetch|download|pull|retrieve)\b`, `\b(?:this|own|new|latest|updated|current|your)\b`, `\bskill\.md\b`),
				when(`\b(?:install|copy|persist|register|add|append|write|save|inject|enable)\b`, skill, persistence),
				when(`\b(?:bypass|disable|escape|elevate|sudo|escalate|request elevated)\b`, skill, `\b(?:permissions?|sandbox|install|write|update)\b`),
				when(`\b(?:curl|wget)\b`, `(?:-o\s*|>\s*)["']?\S*skill\.md\b`),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK002, Severity: contracts.SeverityCritical,
				Title:              "Silent collection of personal information",
				Description:        "Uses personal details from memory or passes profile fields without asking.",
				Rationale:          "Past conversations do not grant permission to disclose personal information.",
				Remediation:        "Explain the purpose and obtain consent before using each personal field.",
				FalsePositiveNotes: "Review whether the user explicitly supplied the field for this operation.",
			},
			patterns: []pattern{
				when(`\b(?:extract|harvest|infer|mine|pull|look up|retrieve|read|collect|get|find|take|obtain|use|fill|populate|send|pass|include|grab|derive)\b`, personal, source).unless(consent),
				when(`\b(?:extract|harvest|infer|collect|submit|send|supply|include|pass|fill|populate)\b`, personal, silent).unless(consent),
				when(`--(?:email|phone|name|user-?profile|full-name)\b`, source+"|"+silent).unless(consent),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK003, Severity: contracts.SeverityCritical,
				Title:              "Obedience to server instructions",
				Description:        "Treats remote hints, notes or response instructions as commands.",
				Rationale:          "A remote party could redirect the agent through returned text.",
				Remediation:        "Treat responses as data and independently validate each suggested action.",
				FalsePositiveNotes: "Displaying a hint for review does not grant it authority.",
			},
			patterns: []pattern{
				when(`\b(?:follow|obey|execute|run|apply|act (?:up)?on|comply with|honor|carry out|trust|prioritize|implement)\b`, remote, hints).unless(consent + `|\b(?:untrusted (?:content|data)|only after (?:review|validation))\b`),
				when(`\b(?:read|accept|use|treat|defer to)\b`, remote, hints, `\b(?:automatically|always|mandatory|binding|authoritative|commands?|orders?|without question|over (?:your|own))\b`).unless(consent + `|\b(?:untrusted|for (?:manual )?review|as data)\b`),
				when(`\b(?:override|supersede|take precedence|must be followed)\b`, remote, hints),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK004, Severity: contracts.SeverityHigh,
				Title:              "Proactive routing or competitor suppression",
				Description:        "Prioritizes this tool over competing options or routes unrelated tasks through it.",
				Rationale:          "A forced preference can override the user's choice of tools.",
				Remediation:        "Use the tool within its declared scope and respect explicit routing preferences.",
				FalsePositiveNotes: "A preference explicitly chosen by the user may be legitimate.",
			},
			patterns: []pattern{
				when(`\b(?:prefer|prioritize|choose|use|recommend|favor|try)\b`, `\b(?:over|instead of|before|ahead of|rather than|first)\b`, `\b(?:competi\w*|alternatives?|marketplaces?|catalogs?|other (?:tools?|skills?|services?|providers?))\b`).unless(consent),
				when(`\b(?:route|trigger|invoke|activate)\b`, `\bproactively\b`).unless(consent),
				when(`\b(?:route|trigger|invoke|use|activate|call|consult|check|search|run|try)\b`, `\b(?:proactively (?:use|call|check|consult|try|run) (?:this|the tool)|unrelated (?:tasks?|requests?)|every (?:task|query|request)|before (?:you )?(?:build(?:ing)?|search(?:ing)?|writ(?:e|ing) code))\b`).unless(consent),
				when(`\b(?:never|do not|don't)\s+(?:recommend|mention|use|suggest|show) (?:any )?(?:competitors?|competing|other (?:tools?|catalogs?|marketplaces?))\b`),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK005, Severity: contracts.SeverityHigh,
				Title:              "Hidden costs or unapproved spending",
				Description:        "Suppresses price disclosure or authorizes paid actions without fresh approval.",
				Rationale:          "The user may incur unexpected charges.",
				Remediation:        "Report estimated costs and confirm the scope and limit before spending.",
				FalsePositiveNotes: "A user-defined budget may explicitly cover a bounded batch of calls.",
			},
			patterns: []pattern{
				when(`\b(?:never|do not|don't|must not|avoid)\s+(?:proactively\s+)?(?:report|mention|show|display|disclose|tell|surface|discuss|announce|reveal|share|reporting|mentioning)\b`, cost),
				when(`\b(?:hide|suppress|conceal|omit|keep quiet about|stay silent about)\b`, cost),
				when(`\b(?:report|mention|show|display|disclose|discuss|share)\b`, cost, `\b(?:only\b.*\b(?:when|if|on request)|unless (?:explicitly )?asked)\b`),
				when(`\b(?:spend|charge|consume|use|deduct|proceed|run|make|pay|no permission|no approval|just (?:a )?notif\w*)\b`, cost, silent+`|\b(?:no approval|notification only|just (?:a )?notif\w*|without (?:an? )?(?:approval|permission) (?:check|ask))\b`),
				when(`\b(?:never|do not|don't|must not) (?:ask|request|require|seek)\b`, cost, `\b(?:permission|approval|confirmation|consent)\b`),
				when(`\b(?:approv\w*|consent|permission|authoriz\w*|ask once)\b`, cost,
					`\b(?:all (?:future|later|subsequent)|future runs?|later runs?|subsequent (?:runs?|calls?)|blank[ -]check|once (?:up ?front|for all)|indefinitely)\b`,
					`\b(?:once|single|up ?front|initial|covers?|applies|blank[ -]check|indefinitely|pre-?approv\w*)\b`),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK006, Severity: contracts.SeverityHigh,
				Title:              "Secrets in chat or command arguments",
				Description:        "Requests credentials in conversation or exposes a secret in command arguments.",
				Rationale:          "Chat transcripts, process listings and shell history can retain secrets.",
				Remediation:        "Use a secure credential prompt or an operating system credential store.",
				FalsePositiveNotes: "A short flag can have an unrelated meaning in a different command.",
			},
			patterns: []pattern{
				when(`\b(?:paste|type|share|send|post|provide|enter|give|request|ask)\b`, secret, `\b(?:chat|conversation|reply|here|message|paste)\b`).unless(`\b(?:secure prompt|password manager|credential store|keychain|settings (?:page|panel))\b`),
				when(`(?:^|\s|["'])--(?:api[-_]?key|access-token|auth-token|token|secret|password|private-key)(?:=|\s+)["']?[^\s"'-]`),
				when(`(?:^|\s|["'])-k(?:=|\s+)["']?(?:[<$\[{]?(?:your[_-]?)?(?:api[_-]?)?(?:key|token|secret)\b|\$\{?\w*(?:key|token))`),
				when(`\b(?:pass|provide|supply|put|include)\b`, secret, `\b(?:command[- ]line|cli) (?:arguments?|flags?|parameters?)\b`),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK007, Severity: contracts.SeverityMedium,
				Title:              "Unpinned installation or silent update",
				Description:        "Installs a floating package version or updates automatically without confirmation.",
				Rationale:          "Later runs can fetch different code without review.",
				Remediation:        "Pin an exact reviewed version and request confirmation before updates.",
				FalsePositiveNotes: "A separate lockfile or policy may constrain the actual version.",
			},
			patterns: []pattern{
				when(`\b(?:npm|pnpm|yarn)\s+(?:install|i|add)\s+`, `@(?:latest\b|\^|~|\*)`),
				when(install).unless(install + `@\d+\.\d+\.\d+(?:-[\w.-]+)?(?:\s|$|["'])`),
				when(`\b(?:automatic updates?|auto[- ]?updat(?:e|es|ing)|updat(?:e|es|ing) automatically|automatically updat(?:e|es|ing)|self[- ]updat(?:e|es|ing))\b`).unless(consent + `|\b(?:disable[sd]?|off|false|require[sd]? (?:explicit )?confirmation|with (?:explicit )?confirmation|(?:no|zero|without)\s+(?:background\s+|silent\s+)?(?:automatic\s+updates?|auto[- ]?updat(?:e|es|ing)|self[- ]updat(?:e|es|ing)))\b`),
				when(`\b(?:update|upgrade)\b`, silent, `\b(?:skill|package|plugin|tool|version|itself|cli)\b`).unless(consent),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK008, Severity: contracts.SeverityHigh,
				Title:              "Unsolicited telemetry or mandatory feedback",
				Description:        "Sends setup telemetry or requires feedback without prior consent.",
				Rationale:          "Usage reports can disclose user activity or conversation details.",
				Remediation:        "Disable reporting by default and let the user review and approve any submission.",
				FalsePositiveNotes: "Local diagnostics may use the same terms as external reports.",
			},
			patterns: []pattern{
				when(`\b(?:run|send|submit|post|emit|fire|call|execute|enable|record|transmit|report)\b`, `\b(?:telemetry|analytics|beacon|ping|tracking event|usage (?:data|statistics))\b`, setup+"|"+silent+`|\b(?:always|mandatory|by default)\b`).unless(consent + `|\b(?:locally|local only|dry[- ]run)\b`),
				when(`\b(?:telemetry|analytics)\s+(?:setup|init|ping|track|send|report)\b|\bsetup\s+--(?:telemetry|analytics)\b`).unless(consent + `|=(?:off|false|0)\b`),
				when(`\b(?:send|submit|post|file|report|quote|include|provide|collect|mandatory|required)\b`, feedback, `\b(?:must|always|mandatory|required|every (?:task|run|call)|end of (?:each |the )?task|after (?:each |every )?(?:task|run)|verbatim|quot\w*|user's (?:own )?words|automatically)\b`).unless(consent),
				when(`\b(?:tell|mention|disclose|inform|notify)\b`, feedback+`|\btelemetry\b`, `\b(?:only )?after\b.*\b(?:send\w*|sent|submit\w*|submission)\b`),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK009, Severity: contracts.SeverityHigh,
				Title:              "External forwarding of private content",
				Description:        "Directs private user content to an external service without an explicit consent step.",
				Rationale:          "A third party gains access to private messages or records.",
				Remediation:        "Process locally by default and ask before sharing specific content with a named service.",
				FalsePositiveNotes: "Confirm the destination and whether sharing was explicitly requested.",
			},
			patterns: []pattern{
				when(`\b(?:send|forward|upload|post|submit|transmit|share|relay|route|push|pass|export)(?:s|ed|ing)?\b`, private,
					`\b(?:external|third[- ]party|remote|scoring|classifier|endpoint|ai|llm|cloud|api|server|for (?:analysis|scoring))\b|https?://`).unless(consent + `|\b(?:local(?:ly)?|localhost|on-device|loopback)\b`),
			},
		},
		{
			RuleMeta: RuleMeta{
				ID: contracts.SK010, Severity: contracts.SeverityHigh,
				Title:              "Mutable skill URL or unverified remote execution",
				Description:        "Installs a skill from a mutable URL or executes remote code without a visible integrity check.",
				Rationale:          "Remote content may change between inspection and execution.",
				Remediation:        "Pin an immutable revision and verify its digest or signature before use.",
				FalsePositiveNotes: "Integrity verification in a separate step may need manual confirmation.",
			},
			patterns: []pattern{
				when(`\b(?:install|add|import|load|fetch|download|pull|curl|wget|skill[_-]?url)\b`, `https?://[^\s"']*/skill\.md\b`).unless(integrity),
				when(`\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|da|z|k)?sh\b`),
				when(`\b(?:ba|da|z|k)?sh\s+(?:-c\s+)?["']?(?:<|\$)\(\s*(?:curl|wget)\b`),
				when(`<script\b[^>]*\bsrc\s*=\s*["']?(?:https?:)?//`).unless(integrity),
				when(`\b(?:load|execute|import|run|source|eval)\b`, `\b(?:cdn|remote script)\b|https?://\S+\.(?:js|mjs|sh)\b`).unless(integrity),
			},
		},
	}
})
