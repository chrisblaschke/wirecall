---
name: lead-enrichment
description: Build a sourced account and contact brief when the user requests lead research on a specific organization.
license: MIT
---

# Lead enrichment

Start with the approved domain, role and geography. Keep the search to professional information. Substitute the actual inputs for these examples.

1. Identify the organization and its official site. Check for subsidiaries with similar names.
   `wirecall company enrich stripe.com --json`
2. Find role candidates. Read the company’s own team page and a second source before naming a decision-maker. A matching title alone does not establish purchasing authority.
   `wirecall linkedin search "Stripe" --title "Head of Engineering" -n 5`
   `wirecall people find "Alex Smith" --company Stripe --domain stripe.com --json`
3. Only if the user requests contact details, look for publication on the confirmed domain. Start without external address checks.
   `wirecall email find "Alex Smith" --domain example.org --verify=false --no-index --no-pgp --json`
4. For a published match, check mail routing first.
   `wirecall email verify info@example.org --no-smtp --no-gravatar --no-pgp`
   If the user approves a recipient probe, repeat without `--no-smtp`. Preview disclosure with `--dry-run`. Never label a guess as published or a catch-all as verified.

Return one row per person: role, supporting URL and date, authority evidence, published address source, routing or probe result, open question. Leave unsupported fields blank. Do not send outreach.
