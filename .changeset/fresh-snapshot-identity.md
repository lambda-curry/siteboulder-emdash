---
"emdash": patch
---

Fixes snapshot exports in subject-based external auth mode so browser requests require current provider membership, including when an Astro session is still active. Signed preview requests continue to receive published content only.
