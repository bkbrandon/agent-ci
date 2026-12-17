PHASE 2 (FINAL JUDGE): Verify the PR diff, criteria cards, Stage 1 scanner evidence, and candidate evidence from the Phase-1 Scout report. Confirm real defects, reject false positives, check for any missed blocking correctness/security/concurrency/testing bugs, use `view_file` or `read_pr_diff` only if strict line verification is required, and immediately invoke `finish` with your authoritative `PRReviewVerdict`.

{{include "shared/trust_boundary.md"}}
