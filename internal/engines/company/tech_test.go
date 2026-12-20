package company

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	c "github.com/chrisblaschke/wirecall/internal/contracts"
	"github.com/chrisblaschke/wirecall/internal/htmlx"
	"github.com/chrisblaschke/wirecall/internal/nettest"
)

func TestAssetIndexMatchesCatalogOrder(t *testing.T) {
	var rules []rule
	if err := json.Unmarshal(ruleData, &rules); err != nil {
		t.Fatal(err)
	}
	// Include nested subdomains, lookalikes and any overlapping suffix rules.
	for _, r := range rules {
		if r.Kind != "asset" {
			continue
		}
		for _, host := range []string{r.Value, "cdn.eu." + r.Value, "not" + r.Value, r.Value + ".example"} {
			var want, got []string
			for _, other := range rules {
				if other.Kind == "asset" && suffix(host, other.Value) && !slices.Contains(want, other.Name) {
					want = append(want, other.Name)
				}
			}
			var found signals
			doc := htmlx.Parse([]byte(`<script src="https://`+strings.ToUpper(host)+`/wp-content/x.js"></script>`), "")
			found.page(doc, nil, "https://example.org/")
			for _, v := range found {
				got = append(got, v.Name)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: got %v, want %v", host, got, want)
			}
		}
	}
}

func TestMailRulesWithoutPage(t *testing.T) {
	f := nettest.New().AddDNS("MX", "example.org", c.DNSAnswer{MX: []c.MXRecord{{Host: "ASPMX.L.GOOGLE.COM."}}})
	if info := mail(t.Context(), f.Env(), "example.org"); info.provider != "Google Workspace" {
		t.Fatal(info)
	}
}

func TestHeaderRulesWithoutPage(t *testing.T) {
	var found signals
	found.page(nil, map[string][]string{"Cf-Ray": {"test"}}, "https://example.org/")
	if len(found) != 1 || found[0].Name != "Cloudflare" {
		t.Fatal(found)
	}
}
