---
name: competitor-watch
description: Compare a competitor's public pages, open roles, news and developer reactions with a supplied baseline.
license: MIT
---

# Competitor watch

Use the approved domain and comparison window. Ask for the previous dated snapshot. Without one, report a baseline, not changes. Do not schedule monitoring.

```sh
wirecall web map https://stripe.com --include pricing -n 10
wirecall web scrape https://stripe.com/pricing --md
wirecall company jobs stripe.com --json
wirecall social news "Stripe" --since 7d
wirecall social hn "Stripe" --tags comment --since 7d
```

Read the official careers page as well as the applicant tracking board. Compare the same region, currency, billing interval and tier. Ignore timestamps, menus and unrelated page churn. For roles, match stable IDs and note closed or reposted jobs only when both observations had comparable coverage.

For each material change give the before and after text, observation dates, URLs, likely customer impact and a confidence label. Separate independent reporting from syndicated press releases. Quote representative HN comments in context. They do not measure market sentiment. Flag unavailable pages and truncated results.
