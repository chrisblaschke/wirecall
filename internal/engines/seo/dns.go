package seo

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/textx"
)

var selector = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,63}$`)

func dnsQueries(in c.Input) ([]c.DNSQuery, error) {
	host := strings.TrimSuffix(strings.ToLower(in.String("domain")), ".")
	if !c.ValidFixedOrigin("https://"+host) || strings.HasPrefix(host, "*.") {
		return nil, c.UsageError("expected a domain")
	}
	var q []c.DNSQuery
	for _, kind := range []string{"A", "AAAA", "MX", "TXT", "NS", "CNAME"} {
		q = append(q, c.DNSQuery{Name: host, Type: kind})
	}
	q = append(q, c.DNSQuery{Name: "_dmarc." + host, Type: "TXT"})
	if len(in.List("dkim-selectors")) > 10 {
		return nil, c.UsageError("at most ten DKIM selectors")
	}
	for _, s := range in.List("dkim-selectors") {
		if !selector.MatchString(s) {
			return nil, c.UsageError("invalid DKIM selector")
		}
		q = append(q, c.DNSQuery{Name: s + "._domainkey." + host, Type: "TXT"})
	}
	if provider := in.String("doh"); provider != "" {
		if len(in.Sources) > 0 && !slices.Contains(in.Sources, provider) {
			return nil, c.UsageError("the selected resolver is not in --sources")
		}
		if !slices.ContainsFunc(resolvers, func(s c.SourceSpec) bool { return s.ID == provider }) {
			return nil, c.UsageError("unknown DoH provider")
		}
		for _, t := range []string{"CAA", "SOA", "DS"} {
			q = append(q, c.DNSQuery{Name: host, Type: t, DoH: provider})
		}
	}
	return q, nil
}

func dns(ctx context.Context, env c.Env, in c.Input, r *c.EngineResult) {
	queries, err := dnsQueries(in)
	if err != nil {
		r.Fail(err)
		return
	}
	d := c.DNSReport{Domain: queries[0].Name, DKIM: map[string]string{}}
	if in.String("doh") == "" {
		for _, t := range []string{"CAA", "SOA", "DNSSEC"} {
			d.NotChecked = append(d.NotChecked, t+": not checked (use --doh)")
		}
	}
	answers := make([]c.DNSAnswer, len(queries))
	errs := make([]error, len(queries))
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Go(func() { answers[i], errs[i] = env.Net.Resolve(ctx, q) })
	}
	wg.Wait()
	failures := 0
	var spfChecked, dmarcChecked bool
	for i, q := range queries {
		if err := errs[i]; err != nil {
			failures++
			r.Warn(q.Name+" "+q.Type+": "+err.Error(), true)
			d.NotChecked = append(d.NotChecked, q.Name+" "+q.Type)
			continue
		}
		a := answers[i]
		first := ""
		if len(a.Records) > 0 {
			first = a.Records[0]
		}
		switch q.Type {
		case "A":
			d.A = a.Records
		case "AAAA":
			d.AAAA = a.Records
		case "NS":
			d.NS = a.Records
		case "MX":
			d.MX = a.MX
			d.MailProvider = textx.MailProvider(d.Domain, d.MX)
		case "CAA":
			d.CAA = a.Records
		case "CNAME":
			d.CNAME = first
		case "SOA":
			d.SOA = first
		case "DS":
			msg := "No DS delegation record returned"
			if first != "" {
				msg = "DS delegation record published; the DNSSEC chain was not independently validated"
			}
			d.Findings = append(d.Findings, finding("dns.dnssec", c.FindingInfo, msg, ""))
		case "TXT":
			switch {
			case q.Name == d.Domain:
				spfChecked = true
				d.TXT = a.Records
				for _, v := range a.Records {
					if fields := strings.Fields(v); len(fields) > 0 && strings.EqualFold(fields[0], "v=spf1") {
						d.SPF = v
					}
				}
			case strings.HasPrefix(q.Name, "_dmarc."):
				dmarcChecked = true
				for _, v := range a.Records {
					if tag, _, _ := strings.Cut(v, ";"); strings.EqualFold(strings.TrimSpace(tag), "v=DMARC1") {
						d.DMARC = v
					}
				}
			default:
				sel, _, _ := strings.Cut(q.Name, ".")
				for _, v := range a.Records {
					if strings.Contains(v, "p=") {
						d.DKIM[sel] = v
					}
				}
			}
		}
	}
	if failures == len(queries) {
		r.Fail(errs[0])
		return
	}
	if len(d.MX) > 0 {
		if d.SPF == "" && spfChecked {
			d.Findings = append(d.Findings, finding("dns.spf", c.FindingWarning, "No SPF policy published", ""))
		}
		if d.DMARC == "" && dmarcChecked {
			d.Findings = append(d.Findings, finding("dns.dmarc", c.FindingWarning, "No DMARC policy published", ""))
		}
	}
	r.Add(d)
}
