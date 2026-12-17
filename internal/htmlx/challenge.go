package htmlx

import (
	"bytes"
	"strings"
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

// DetectChallenge inspects response status, headers, and a bounded prefix of
// the body for anti-bot challenge or interstitial pages. It avoids false
// positives on normal articles that merely discuss WAFs or CAPTCHAs by
// requiring either unambiguous challenge headers or thin visible text paired
// with active challenge signatures.
func DetectChallenge(status int, headers map[string][]string, body []byte) (ChallengeMatch, bool) {
	if strings.Contains(strings.ToLower(headerGet(headers, "Cf-Mitigated")), "challenge") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cf-mitigated header"}, true
	}
	if action := strings.ToLower(strings.TrimSpace(headerGet(headers, "X-Amzn-Waf-Action"))); action == "challenge" || action == "captcha" {
		return ChallengeMatch{Provider: "aws_waf", Reason: "x-amzn-waf-action header"}, true
	}
	if strings.EqualFold(strings.TrimSpace(headerGet(headers, "X-Datadome")), "protected") {
		return ChallengeMatch{Provider: "datadome", Reason: "x-datadome header"}, true
	}
	if strings.TrimSpace(headerGet(headers, "X-Px-Blocked")) != "" {
		return ChallengeMatch{Provider: "perimeterx", Reason: "x-px-blocked header"}, true
	}

	non200 := status != 0 && status != 200
	server := strings.ToLower(headerGet(headers, "Server"))
	if strings.Contains(server, "datadome") && non200 {
		return ChallengeMatch{Provider: "datadome", Reason: "datadome server header"}, true
	}

	if !IsHTMLBody(headerGet(headers, "Content-Type"), body) || len(body) == 0 {
		return ChallengeMatch{}, false
	}

	lower := strings.ToLower(string(body[:min(len(body), maxChallengeScanBytes)]))
	title := extractLowerTitle(lower)
	visible := visibleTextSample(lower, visibleSampleCap)
	thin := len(visible) <= thinVisibleBytes
	veryThin := len(visible) <= veryThinVisibleBytes

	if strings.Contains(server, "datadome") && thin {
		return ChallengeMatch{Provider: "datadome", Reason: "datadome server header"}, true
	}

	if !non200 && !thin {
		return ChallengeMatch{}, false
	}

	// Cloudflare Turnstile / JS challenge / Attention Required.
	if strings.Contains(title, "just a moment") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "just a moment title"}, true
	}
	if strings.Contains(title, "attention required") && (non200 || veryThin || strings.Contains(lower, "cloudflare")) {
		return ChallengeMatch{Provider: "cloudflare", Reason: "attention required title"}, true
	}
	if containsAny(lower,
		"/cdn-cgi/challenge-platform/", "cf-chl-", "cf-turnstile",
		"challenges.cloudflare.com/turnstile", "window._cf_chl_opt",
		"challenge-running",
	) {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare challenge marker"}, true
	}
	if (non200 || veryThin) && containsAny(visible, "ddos protection by cloudflare", "performance & security by cloudflare") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare interstitial"}, true
	}
	if strings.Contains(visible, "you have been blocked") && containsAny(lower, "cloudflare", "ray id") {
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare block page"}, true
	}

	// DataDome.
	if containsAny(lower,
		"geo.captcha-delivery.com", "ct.captcha-delivery.com",
		"captcha-delivery.com/captcha", "datadome.co/captcha",
		`id="datadome"`, `id='datadome'`,
	) || (containsAny(lower, "var dd={", "window.dd=") && containsAny(lower, "datadome", "captcha-delivery")) {
		return ChallengeMatch{Provider: "datadome", Reason: "datadome challenge marker"}, true
	}

	// PerimeterX / HUMAN.
	if containsAny(lower,
		"px-captcha", "px-block", "captcha.px-cdn.net", "captcha.px-cloud.net",
	) {
		return ChallengeMatch{Provider: "perimeterx", Reason: "perimeterx challenge marker"}, true
	}
	if strings.Contains(title, "access to this page has been denied") {
		return ChallengeMatch{Provider: "perimeterx", Reason: "perimeterx denied title"}, true
	}
	if (non200 || veryThin) && strings.Contains(visible, "press & hold") && containsAny(visible, "human", "robot", "confirm") {
		return ChallengeMatch{Provider: "perimeterx", Reason: "human press-and-hold challenge"}, true
	}

	// Akamai Bot Manager.
	if containsAny(lower, "/_sec/cp_challenge/", "bm-verify") {
		return ChallengeMatch{Provider: "akamai", Reason: "akamai challenge marker"}, true
	}
	if strings.Contains(title, "access denied") && containsAny(lower, "errors.edgesuite.net", "reference #", "akamai") {
		return ChallengeMatch{Provider: "akamai", Reason: "akamai access denied"}, true
	}

	// AWS WAF.
	if containsAny(lower, "aws-waf-captcha", "awswafintegration", "token.awswaf.com", "awswaf.com/jsapi", "gokuprops") ||
		(strings.Contains(lower, "challenge.js") && strings.Contains(lower, "awswaf")) {
		return ChallengeMatch{Provider: "aws_waf", Reason: "aws waf challenge marker"}, true
	}

	// Imperva / Incapsula.
	if containsAny(lower, "/_incapsula_resource", "incapsula incident id") {
		return ChallengeMatch{Provider: "incapsula", Reason: "incapsula challenge marker"}, true
	}
	if strings.Contains(title, "pardon our interruption") {
		return ChallengeMatch{Provider: "incapsula", Reason: "pardon our interruption title"}, true
	}

	if containsAny(lower, "anomaly.js", "anomaly-modal") {
		return ChallengeMatch{Provider: "captcha", Reason: "captcha challenge marker"}, true
	}

	// Short login and contact forms often include sensors or widgets. On a
	// successful response, require independent evidence of an interstitial.
	captchaTitle := strings.HasPrefix(title, "captcha") || containsAny(title, "captcha verification", "human verification", "are you a robot", "robot or human")
	sensor := challengeSensor(lower)
	reason := interstitialReason(title, visible, non200 || veryThin || sensor.Provider != "")
	if sensor.Provider != "" && (non200 || captchaTitle || reason != "") {
		return sensor, true
	}
	if captchaTitle {
		return ChallengeMatch{Provider: "captcha", Reason: "captcha title"}, true
	}
	if reason != "" {
		return ChallengeMatch{Provider: "interstitial", Reason: reason}, true
	}
	return ChallengeMatch{}, false
}

func challengeSensor(lower string) ChallengeMatch {
	switch {
	case containsAny(lower, "_pxhd", "window._pxappid", "perimeterx.net/"):
		return ChallengeMatch{Provider: "perimeterx", Reason: "perimeterx challenge marker"}
	case containsAny(lower, "akam-sw", "akamai_bm"):
		return ChallengeMatch{Provider: "akamai", Reason: "akamai challenge marker"}
	case containsAny(lower, "visid_incap", "incap_ses_"):
		return ChallengeMatch{Provider: "incapsula", Reason: "incapsula challenge marker"}
	case containsAny(lower, `id="challenge-form"`, `id='challenge-form'`):
		return ChallengeMatch{Provider: "cloudflare", Reason: "cloudflare challenge marker"}
	case containsAny(lower, "challenge-form", "g-recaptcha", "h-captcha", "hcaptcha.com/1/api.js"):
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
	if containsAny(visible,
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

// DetectWalled reports whether an HTTP response is a sign-in wall. On HTTP 200
// it requires either a login <title> or thin visible text with a sign-in prompt
// so long articles mentioning sign-in do not false-positive.
func DetectWalled(status int, headers map[string][]string, body []byte) bool {
	if status == 401 || status == 407 {
		return true
	}
	if !IsHTMLBody(headerGet(headers, "Content-Type"), body) || len(body) == 0 {
		return false
	}
	lower := strings.ToLower(string(body[:min(len(body), maxChallengeScanBytes)]))
	title := extractLowerTitle(lower)
	if title == "sign in" || title == "log in" || title == "login" || strings.HasSuffix(title, "login required") || strings.Contains(title, "login required") {
		return true
	}
	visible := visibleTextSample(lower, visibleSampleCap)
	if status != 200 || len(visible) <= thinVisibleBytes {
		return containsAny(visible, "sign in to continue", "log in to continue")
	}
	return false
}

func headerGet(headers map[string][]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func extractLowerTitle(lower string) string {
	start := strings.Index(lower, "<title")
	if start < 0 {
		return ""
	}
	gt := strings.IndexByte(lower[start:], '>')
	if gt < 0 {
		return ""
	}
	rest := lower[start+gt+1:]
	end := strings.Index(rest, "</title>")
	if end < 0 {
		end = min(len(rest), 200)
	}
	return collapse(rest[:end])
}

// visibleTextSample extracts a bounded, whitespace-collapsed visible-text
// sample from lowercased HTML while skipping <script>, <style>, and comments.
// It preserves <noscript> text because interstitials often place cookie/JS
// instructions inside <noscript>.
func visibleTextSample(lower string, limit int) string {
	var b strings.Builder
	b.Grow(min(limit, len(lower)))
	inSpace := true
	i := 0
	for i < len(lower) && b.Len() < limit {
		if lower[i] == '<' {
			if strings.HasPrefix(lower[i:], "<!--") {
				if end := strings.Index(lower[i+4:], "-->"); end >= 0 {
					i += 4 + end + 3
					continue
				}
				break
			}
			if skip := skipRawBlock(lower[i:], "script"); skip > 0 {
				i += skip
				continue
			}
			if skip := skipRawBlock(lower[i:], "style"); skip > 0 {
				i += skip
				continue
			}
			gt := strings.IndexByte(lower[i:], '>')
			if gt < 0 {
				break
			}
			i += gt + 1
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		c := lower[i]
		i++
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' {
			if !inSpace && b.Len() > 0 {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteByte(c)
		inSpace = false
	}
	return strings.TrimSpace(b.String())
}

func skipRawBlock(s, tag string) int {
	prefix := "<" + tag
	if !strings.HasPrefix(s, prefix) {
		return 0
	}
	if len(s) > len(prefix) {
		next := s[len(prefix)]
		if next != '>' && next != ' ' && next != '\t' && next != '\n' && next != '\r' && next != '/' {
			return 0
		}
	}
	closeTag := "</" + tag + ">"
	if end := strings.Index(s[len(prefix):], closeTag); end >= 0 {
		return len(prefix) + end + len(closeTag)
	}
	return len(s)
}

func containsAny(s string, items ...string) bool {
	for _, item := range items {
		if strings.Contains(s, item) {
			return true
		}
	}
	return false
}
