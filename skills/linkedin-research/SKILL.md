---
name: linkedin-research
description: Corroborate public LinkedIn profiles, company pages and guest job postings for a user-specified target.
license: MIT
---

# Public LinkedIn research

Use the supplied URL or slug first. If the user provided only a name, search with an employer or location. Do not merge people on name alone.

```sh
wirecall linkedin search "Satya Nadella" --company Microsoft -n 5
wirecall linkedin profile satyanadella --json
wirecall linkedin company microsoft --json
wirecall linkedin jobs "product manager" --company Microsoft --posted week -n 10
```

For a specific posting, use `wirecall linkedin job ID` with the returned ID. Check employer, location and date against the employer’s own listing. For a person, compare the profile URL and current title with an official bio or a publication. Try `wirecall people find "Satya Nadella" --domain microsoft.com`.

Return a short evidence table: claim, direct URL, corroboration, disagreement. Distinguish page content from search snippets and historical claims. Check source statuses even on success. If the page is walled, mark it unavailable. Never request cookies or try to bypass access controls.
