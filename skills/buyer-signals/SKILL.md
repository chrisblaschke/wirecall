---
name: buyer-signals
description: Evaluate public evidence of a company’s need for a product, using discussion, hiring and dated announcements.
license: MIT
---

# Buyer signals

Define the account, the problem and a time window. Write one observation that would weaken the hypothesis before searching. Use public terms, not internal account notes.

```sh
wirecall social hn "database migration" --tags comment --since 30d
wirecall company jobs stripe.com --query database -n 15
wirecall social news "Stripe database" --since 30d
wirecall web search "Stripe database migration" --site stripe.com
```

Read the underlying post, job description or announcement. Record the quote, date, URL and who made the claim. Confirm affiliation independently before attributing a comment to the company. Collapse articles about the same event.

Rank evidence: an explicit published evaluation is stronger than a job requirement, which is stronger than unrelated discussion. A hiring ad may indicate a plan to build internally. Never infer purchasing intent or available funds from a keyword.

Return at most three signals, each with an alternative explanation and one neutral question to ask. If nothing survived review, say so.
