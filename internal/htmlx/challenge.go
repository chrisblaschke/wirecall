package htmlx

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxChallengeScanBytes = 128 << 10
	thinVisibleBytes      = 1500
	veryThinVisibleBytes  = 800
	visibleSampleCap      = 2400
)

// ChallengeMatch describes a detected anti-bot challenge, CAPTCHA, or
// interstitial page. Detection is strictly passive: wirecall never solves or
// bypasses challenges.
type ChallengeMatch struct {
	Provider string // cloudflare, datadome, perimeterx, akamai, aws_waf, incapsula, captcha, interstitial
	Reason   string
}

// IsHTMLBody reports whether an HTTP response should be inspected as HTML,
// handling empty MIME types and case-insensitive <!doctype html prefixes.
func IsHTMLBody(mime string, body []byte) bool {
	mime = strings.ToLower(mime)
	if mime == "" || strings.Contains(mime, "html") {
		return true
	}
	return hasHTMLPrefix(body)
}

func hasHTMLPrefix(body []byte) bool {
	trimmed := bytes.TrimSpace(body[:min(len(body), 512)])
	if len(trimmed) == 0 || trimmed[0] != '<' {
		return false
	}
	lower := strings.ToLower(string(trimmed[:min(len(trimmed), 64)]))
	for _, prefix := range []string{"<!doctype html", "<html", "<head", "<title", "<body"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// ClassifyHTML returns a passive challenge match (empty if none) and an
// independent sign-in wall flag. A response can have both.
func ClassifyHTML(status int, headers map[string][]string, body []byte) (ChallengeMatch, bool) {
	non200 := status != 0 && status != 200
	datadome := strings.Contains(strings.ToLower(headerGet(headers, "Server")), "datadome")
	match := headerChallenge(headers, datadome, non200)
	wall := status == 401 || status == 407
	if len(body) == 0 || !IsHTMLBody(headerGet(headers, "Content-Type"), body) {
		return match, wall
	}
	body = body[:min(len(body), maxChallengeScanBytes)]
	title := lowerTitle(body)
	visible := visibleTextSample(body, status == 200)
	thin := len(visible) <= thinVisibleBytes
	wall = wall || title == "sign in" || title == "log in" || title == "login" || strings.Contains(title, "login required") ||
		(status != 200 || thin) && ContainsAny(visible, "sign in to continue", "log in to continue")

	// Normal articles need neither a full lowercase copy nor a marker scan.
	if match.Provider == "" && (non200 || thin) {
		if datadome {
			match = ChallengeMatch{Provider: "datadome", Reason: "datadome server header"}
		} else {
			match = bodyChallenge(body, title, visible, non200)
		}
	}
	return match, wall
}

// DetectChallenge reports only the challenge classification.
func DetectChallenge(status int, headers map[string][]string, body []byte) (ChallengeMatch, bool) {
	m, _ := ClassifyHTML(status, headers, body)
	return m, m.Provider != ""
}

// DetectWalled reports only the sign-in wall classification.
func DetectWalled(status int, headers map[string][]string, body []byte) bool {
	_, wall := ClassifyHTML(status, headers, body)
	return wall
}

func headerChallenge(headers map[string][]string, datadome, non200 bool) ChallengeMatch {
	if strings.Contains(strings.ToLower(headerGet(headers, "Cf-Mitigated")), "challenge") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cf-mitigated header"}
	}
	if action := strings.ToLower(strings.TrimSpace(headerGet(headers, "X-Amzn-Waf-Action"))); action == "challenge" || action == "captcha" {
		return ChallengeMatch{Provider: "aws_waf", Reason: "x-amzn-waf-action header"}
	}
	if strings.EqualFold(strings.TrimSpace(headerGet(headers, "X-Datadome")), "protected") {
		return ChallengeMatch{Provider: "datadome", Reason: "x-datadome header"}
	}
	if strings.TrimSpace(headerGet(headers, "X-Px-Blocked")) != "" {
		return ChallengeMatch{Provider: "perimeterx", Reason: "x-px-blocked header"}
	}

	if datadome && non200 {
		return ChallengeMatch{Provider: "datadome", Reason: "datadome server header"}
	}

	return ChallengeMatch{}
}

func bodyChallenge(body []byte, title, visible string, non200 bool) ChallengeMatch {
	veryThin := len(visible) <= veryThinVisibleBytes
	// Cloudflare Turnstile / JS challenge / Attention Required.
	if strings.Contains(title, "just a moment") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "just a moment title"}
	}
	lower := strings.ToLower(string(body))
	if strings.Contains(title, "attention required") && (non200 || veryThin || strings.Contains(lower, "cloudflare")) {
		return ChallengeMatch{Provider: "cloudflare", Reason: "attention required title"}
	}
	if ContainsAny(lower,
		"/cdn-cgi/challenge-platform/", "cf-chl-", "cf-turnstile",
		"challenges.cloudflare.com/turnstile", "window._cf_chl_opt",
		"challenge-running",
	) {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare challenge marker"}
	}
	if (non200 || veryThin) && ContainsAny(visible, "ddos protection by cloudflare", "performance & security by cloudflare") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare interstitial"}
	}
	if strings.Contains(visible, "you have been blocked") && ContainsAny(lower, "cloudflare", "ray id") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare block page"}
	}

	// DataDome.
	if ContainsAny(lower,
		"geo.captcha-delivery.com", "ct.captcha-delivery.com",
		"captcha-delivery.com/captcha", "datadome.co/captcha",
		`id="datadome"`, `id='datadome'`,
	) || (ContainsAny(lower, "var dd={", "window.dd=") && ContainsAny(lower, "datadome", "captcha-delivery")) {
		return ChallengeMatch{Provider: "datadome", Reason: "datadome challenge marker"}
	}

	// PerimeterX / HUMAN.
	if ContainsAny(lower,
		"px-captcha", "px-block", "captcha.px-cdn.net", "captcha.px-cloud.net",
	) {
		return ChallengeMatch{Provider: "perimeterx", Reason: "perimeterx challenge marker"}
	}
	if strings.Contains(title, "access to this page has been denied") {
		return ChallengeMatch{Provider: "perimeterx", Reason: "perimeterx denied title"}
	}
	if (non200 || veryThin) && strings.Contains(visible, "press & hold") && ContainsAny(visible, "human", "robot", "confirm") {
		return ChallengeMatch{Provider: "perimeterx", Reason: "human press-and-hold challenge"}
	}

	// Akamai Bot Manager.
	if ContainsAny(lower, "/_sec/cp_challenge/", "bm-verify") {
		return ChallengeMatch{Provider: "akamai", Reason: "akamai challenge marker"}
	}
	if strings.Contains(title, "access denied") && ContainsAny(lower, "errors.edgesuite.net", "reference #", "akamai") {
		return ChallengeMatch{Provider: "akamai", Reason: "akamai access denied"}
	}

	// AWS WAF.
	if ContainsAny(lower, "aws-waf-captcha", "awswafintegration", "token.awswaf.com", "awswaf.com/jsapi", "gokuprops") ||
		(strings.Contains(lower, "challenge.js") && strings.Contains(lower, "awswaf")) {
		return ChallengeMatch{Provider: "aws_waf", Reason: "aws waf challenge marker"}
	}

	// Imperva / Incapsula.
	if ContainsAny(lower, "/_incapsula_resource", "incapsula incident id") {
		return ChallengeMatch{Provider: "incapsula", Reason: "incapsula challenge marker"}
	}
	if strings.Contains(title, "pardon our interruption") {
		return ChallengeMatch{Provider: "incapsula", Reason: "pardon our interruption title"}
	}

	if ContainsAny(lower, "anomaly.js", "anomaly-modal") {
		return ChallengeMatch{Provider: "captcha", Reason: "captcha challenge marker"}
	}

	// Short login and contact forms often include sensors or widgets. On a
	// successful response, require independent evidence of an interstitial.
	captchaTitle := strings.HasPrefix(title, "captcha") || ContainsAny(title, "captcha verification", "human verification", "are you a robot", "robot or human")
	sensor := challengeSensor(lower)
	reason := interstitialReason(title, visible, non200 || veryThin || sensor.Provider != "")
	if sensor.Provider != "" && (non200 || captchaTitle || reason != "") {
		return sensor
	}
	if captchaTitle {
		return ChallengeMatch{Provider: "captcha", Reason: "captcha title"}
	}
	if reason != "" {
		return ChallengeMatch{Provider: "interstitial", Reason: reason}
	}
	return ChallengeMatch{}
}

func challengeSensor(lower string) ChallengeMatch {
	switch {
	case ContainsAny(lower, "_pxhd", "window._pxappid", "perimeterx.net/"):
		return ChallengeMatch{Provider: "perimeterx", Reason: "perimeterx challenge marker"}
	case ContainsAny(lower, "akam-sw", "akamai_bm"):
		return ChallengeMatch{Provider: "akamai", Reason: "akamai challenge marker"}
	case ContainsAny(lower, "visid_incap", "incap_ses_"):
		return ChallengeMatch{Provider: "incapsula", Reason: "incapsula challenge marker"}
	case ContainsAny(lower, `id="challenge-form"`, `id='challenge-form'`):
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare challenge marker"}
	case ContainsAny(lower, "challenge-form", "g-recaptcha", "h-captcha", "hcaptcha.com/1/api.js"):
		return ChallengeMatch{Provider: "captcha", Reason: "captcha widget marker"}
	}
	return ChallengeMatch{}
}

func interstitialReason(title, visible string, allowShortPhrases bool) string {
	// Generic thin-body interstitials.
	if strings.Contains(title, "access denied") && allowShortPhrases {
		return "access denied title"
	}
	if allowShortPhrases && strings.Contains(visible, "checking your browser") {
		return "browser check interstitial"
	}
	if ContainsAny(visible,
		"enable javascript and cookies to continue",
		"please enable cookies and javascript to continue",
		"verify you are human",
		"verify you are a human",
		"verifying you are human",
		"confirm you are not a robot",
		"unusual traffic from your computer",
		"our systems have detected unusual traffic",
		"please wait while we verify",
		"please stand by, while we are checking your browser",
		"complete the security check to access",
		"access to this page has been denied because we believe you are using automation tools",
	) {
		return "interstitial challenge text"
	}
	if allowShortPhrases && strings.Contains(visible, "one more step") && strings.Contains(visible, "security check") {
		return "security check interstitial"
	}

	return ""
}

func headerGet(headers map[string][]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// Match the same Unicode lowercase spelling as the marker scan, without
// folding the entire article. Return the number of input bytes consumed.
func tagPrefix(body []byte, tag string) int {
	i := 0
	for _, want := range tag {
		r, n := utf8.DecodeRune(body[i:])
		if unicode.ToLower(r) != want {
			return 0
		}
		i += n
	}
	return i
}

func findTag(body []byte, tag string) (start, end int) {
	for i := 0; i < len(body); i++ {
		j := bytes.IndexByte(body[i:], '<')
		if j < 0 {
			break
		}
		i += j
		if n := tagPrefix(body[i:], tag); n > 0 {
			return i, i + n
		}
	}
	return -1, -1
}

func lowerTitle(body []byte) string {
	_, start := findTag(body, "<title")
	if start < 0 {
		return ""
	}
	_, rest, ok := bytes.Cut(body[start:], []byte(">"))
	if !ok {
		return ""
	}
	if end, _ := findTag(rest, "</title>"); end >= 0 {
		return collapse(strings.ToLower(string(rest[:end])))
	}
	lower := strings.ToLower(string(rest))
	return collapse(lower[:min(len(lower), 200)])
}

// Keep noscript text: interstitials often put cookie/JS instructions there.
func visibleTextSample(body []byte, stopWhenThick bool) string {
	var b strings.Builder
	b.Grow(min(visibleSampleCap, len(body)))
	space := true
sample:
	for i := 0; i < len(body) && b.Len() < visibleSampleCap; {
		c := body[i]
		switch c {
		case '<':
			if stopWhenThick && b.Len() > thinVisibleBytes {
				if sample := strings.TrimSpace(b.String()); len(sample) > thinVisibleBytes {
					return sample
				}
				stopWhenThick = false
			}
			if bytes.HasPrefix(body[i:], []byte("<!--")) {
				end := bytes.Index(body[i+4:], []byte("-->"))
				if end < 0 {
					break sample
				}
				i += 4 + end + 3
				continue
			}
			if n := skipRawBlock(body[i:]); n > 0 {
				i += n
				continue
			}
			gt := bytes.IndexByte(body[i:], '>')
			if gt < 0 {
				break sample
			}
			i += gt + 1
		case ' ', '\t', '\n', '\r', '\f':
			i++
		default:
			if c < utf8.RuneSelf {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				b.WriteByte(c)
				i++
			} else {
				r, n := utf8.DecodeRune(body[i:])
				b.WriteRune(unicode.ToLower(r))
				i += n
			}
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String()[:min(b.Len(), visibleSampleCap)])
}

func skipRawBlock(body []byte) int {
	if len(body) < 2 || body[1] != 's' && body[1] != 'S' {
		return 0
	}
	for _, tag := range []string{"<script", "<style"} {
		n := tagPrefix(body, tag)
		if n == 0 {
			continue
		}
		if n < len(body) && !strings.ContainsRune("> \t\n\r/", rune(body[n])) {
			return 0
		}
		if _, end := findTag(body[n:], "</"+tag[1:]+">"); end >= 0 {
			return n + end
		}
		return len(body)
	}
	return 0
}

// ContainsAny reports whether s contains at least one substring.
func ContainsAny(s string, items ...string) bool {
	for _, item := range items {
		if strings.Contains(s, item) {
			return true
		}
	}
	return false
}
