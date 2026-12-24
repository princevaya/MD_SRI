# Deduplication Effectiveness Report

This report evaluates the scoring and decision outcomes comparing MD-SRI runs **WITH deduplication** vs **WITHOUT deduplication** across controlled test scenarios.

## Scenario Comparison Matrix

| Scenario | Description | Score WITHOUT Dedup | Score WITH Dedup | Decision WITHOUT Dedup | Decision WITH Dedup | False Positive Impact |
|---|---|---|---|---|---|---|
| Scenario A | No duplicates (baseline) | 4.8000 | 4.8000 | PASS | PASS | None |
| Scenario B | Same CVE in SCA + Container report | 11.2000 | 4.8000 | BLOCK | PASS | PREVENTED FALSE BLOCK |
| Scenario C | Same CVE duplicated 3 times in SCA report | 14.4000 | 4.8000 | BLOCK | PASS | PREVENTED FALSE BLOCK |
| Scenario D | Same CVE in different artifacts (distinct) | 12.8000 | 12.8000 | BLOCK | BLOCK | None |
| Scenario E | Different CVEs in same package (distinct) | 6.4500 | 6.4500 | PASS | PASS | None |
| Scenario F | Missing CVE IDs (distinct findings) | 3.3000 | 3.3000 | PASS | PASS | None |

## Key Findings

1. **Option A Provenance Safety**: In Scenario B, the same CVE was found in both SCA and Container reports. The deduplicator successfully merged them and attributed the merged finding to the **SCA Category** per primary-source rules, preventing double-counting while preserving origin evidence.
2. **Redundant Report Prevention**: In Scenario C, the raw log contains 3 duplicate entries. Without deduplication, the raw score becomes **14.40**, falsely triggering a pipeline block. With deduplication, the score is corrected to **4.80** (PASS), preventing a pipeline block.
3. **Case 5 Safe Isolation**: In Scenario F, findings with empty CVE IDs remain distinct, avoiding unsafe auto-merges that could lead to false negatives.
