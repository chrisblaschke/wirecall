---
name: company-research
description: Research a company's public footprint, legal identity, hiring, technology and recent events.
license: MIT
---

# Company research

Verify the domain, legal entity and ticker before combining records. The commands below use Microsoft as a worked example.

```sh
wirecall company enrich microsoft.com --json
wirecall company tech microsoft.com --json
wirecall company jobs microsoft.com --query engineer -n 20
wirecall company filings MSFT --forms 10-K,10-Q -n 3
wirecall company filings "Microsoft Corporation" --registry gleif
wirecall social news "Microsoft" --since 30d -n 10
```

SEC filings require a configured SEC contact identity. If unavailable, report the gap. GLEIF identifies a legal entity, not a substitute financial filing. Match the legal name and jurisdiction, not just the brand.

Use the latest filing for financial statements and the official site for product claims. A site tag supports a claim about that page, not a company-wide purchase. Deduplicate openings by requisition or application URL. A missing board does not mean zero hiring.

Deliver five dated bullets: business, legal identity, visible technology, hiring and recent events. Cite a primary URL for each and identify the biggest unresolved question.
