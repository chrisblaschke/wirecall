package htmlx

import (
	"strings"
	"testing"
)

func TestDetectChallengePositive(t *testing.T) {
	cases := []struct {
		name     string
		status   int
		headers  map[string][]string
		body     string
		provider string
	}{
		{
			name:     "cloudflare header",
			status:   403,
			headers:  map[string][]string{"Cf-Mitigated": {"challenge"}},
			body:     "<html><body>blocked</body></html>",
			provider: "cloudflare",
		},
		{
			name:     "cloudflare just a moment lowercase doctype",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"application/octet-stream"}},
			body:     "<!doctype html><html><head><title>Just a moment...</title></head><body><script>" + strings.Repeat("var x=1;", 5000) + "</script><noscript>Enable JavaScript and cookies to continue</noscript></body></html>",
			provider: "cloudflare",
		},
		{
			name:     "cloudflare attention required",
			status:   503,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     "<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>Please enable cookies.</body></html>",
			provider: "cloudflare",
		},
		{
			name:     "cloudflare turnstile",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<!doctype html><html><body><div class="cf-turnstile" data-sitekey="abc"></div><script src="/cdn-cgi/challenge-platform/h/b/orchestrate"></script></body></html>`,
			provider: "cloudflare",
		},
		{
			name:     "datadome header",
			status:   403,
			headers:  map[string][]string{"X-DataDome": {"protected"}},
			body:     "",
			provider: "datadome",
		},
		{
			name:     "datadome captcha delivery",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<!doctype html><html><body><iframe src="https://geo.captcha-delivery.com/captcha/?initialCid=1"></iframe></body></html>`,
			provider: "datadome",
		},
		{
			name:     "perimeterx human",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<!doctype html><html><head><title>Access to this page has been denied</title></head><body><div id="px-captcha"></div><p>Press &amp; Hold to confirm you are a human.</p></body></html>`,
			provider: "perimeterx",
		},
		{
			name:     "akamai bot manager",
			status:   403,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<html><head><title>Access Denied</title></head><body>You don't have permission to access this server. Reference #18.2a3b.</body></html>`,
			provider: "akamai",
		},
		{
			name:     "aws waf header",
			status:   202,
			headers:  map[string][]string{"X-Amzn-Waf-Action": {"challenge"}},
			body:     "",
			provider: "aws_waf",
		},
		{
			name:     "aws waf body",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<!doctype html><html><body><div id="aws-waf-captcha"></div><script src="https://token.awswaf.com/jsapi.js"></script></body></html>`,
			provider: "aws_waf",
		},
		{
			name:     "imperva incapsula",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<!doctype html><html><body><iframe src="/_Incapsula_Resource?SWUDNSAI=31"></iframe><p>Incapsula incident ID: 12345</p></body></html>`,
			provider: "incapsula",
		},
		{
			name:     "http 200 thin body checking your browser",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<!doctype html><html><head><title>Please wait</title></head><body><p>Checking your browser before accessing the site. Enable JavaScript and cookies to continue.</p></body></html>`,
			provider: "interstitial",
		},
		{
			name:     "generic recaptcha interstitial",
			status:   200,
			headers:  map[string][]string{"Content-Type": {"text/html"}},
			body:     `<!doctype html><html><body><form class="challenge-form"><div class="g-recaptcha"></div></form></body></html>`,
			provider: "captcha",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := DetectChallenge(tc.status, tc.headers, []byte(tc.body))
			if !ok {
				t.Fatalf("expected challenge detection for %s, got none", tc.name)
			}
			if m.Provider != tc.provider {
				t.Fatalf("got provider %q want %q (reason=%q)", m.Provider, tc.provider, m.Reason)
			}
		})
	}
}

func TestDetectChallengeNegativeNormalArticles(t *testing.T) {
	longProse := strings.Repeat("Security engineers evaluate bot management layers across modern web infrastructure, comparing latency, false positive rates, and user experience across distributed edge networks. ", 18)
	cases := []struct {
		name    string
		status  int
		headers map[string][]string
		body    string
	}{
		{
			name:    "short article mentioning cloudflare and captcha",
			status:  200,
			headers: map[string][]string{"Content-Type": {"text/html"}},
			body:    `<!doctype html><html><head><title>Bot Protection Overview</title></head><body><h1>Bot Protection Overview</h1><p>Modern websites use Cloudflare, DataDome, PerimeterX, Akamai, AWS WAF, and Imperva Incapsula to mitigate abusive traffic and serve CAPTCHA checks only when risk signals spike.</p></body></html>`,
		},
		{
			name:    "long article quoting turnstile and interstitial phrases",
			status:  200,
			headers: map[string][]string{"Content-Type": {"text/html"}},
			body:    `<!doctype html><html><head><title>How Cloudflare Turnstile and CAPTCHAs Work</title></head><body><article><h1>How Cloudflare Turnstile Works</h1><p>` + longProse + `</p><p>Examples include cf-turnstile widgets, g-recaptcha forms, and checking your browser interstitials that tell visitors to enable JavaScript and cookies to continue.</p></article></body></html>`,
		},
		{
			name:    "json api response discussing challenges",
			status:  200,
			headers: map[string][]string{"Content-Type": {"application/json"}},
			body:    `{"title":"Just a moment","provider":"cloudflare","marker":"cf-turnstile","note":"verify you are human"}`,
		},
		{
			name:    "normal article with sign in button in footer",
			status:  200,
			headers: map[string][]string{"Content-Type": {"text/html"}},
			body:    `<!doctype html><html><head><title>Release Notes</title></head><body><main><p>` + longProse + `</p></main><footer><p>Sign in to continue commenting.</p></footer></body></html>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if m, ok := DetectChallenge(tc.status, tc.headers, []byte(tc.body)); ok {
				t.Fatalf("false positive challenge on %s: %+v", tc.name, m)
			}
			if DetectWalled(tc.status, tc.headers, []byte(tc.body)) {
				t.Fatalf("false positive walled on %s", tc.name)
			}
		})
	}
}
