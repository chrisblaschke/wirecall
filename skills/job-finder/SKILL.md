---
name: job-finder
description: Find and cross-check current openings across LinkedIn guest search, employer boards and Hacker News hiring threads.
license: MIT
---

# Job finder

Ask for role, geography, remote constraints, recency and hard exclusions. Use LinkedIn to discover employers, then check direct boards. These examples show three common applicant tracking systems.

```sh
wirecall linkedin jobs "software engineer" --remote --posted week -n 20
wirecall company jobs stripe.com --ats greenhouse --query engineer
wirecall company jobs palantir.com --ats lever --query engineer
wirecall company jobs linear.app --ats ashby --query engineer
wirecall social hn "engineer" --hiring -n 10
```

If a board moved, check the employer's careers page. A missing or walled source means incomplete coverage. Recheck the application link and whether remote means a specific country or timezone. Prefer a live employer listing over a stale repost. Merge duplicates by requisition ID or employer, role and location.

Return up to ten matches: role, employer, location restrictions, posted date, direct application URL, fit and disqualifiers. Quote compensation only when published, retaining currency and pay interval. Do not apply or submit personal details.
