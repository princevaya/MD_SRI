# MD-SRI Statistical Analysis & Baseline Comparison Report

This report evaluates MD-SRI Model G against 5 baselines and 3 ablations using 500 deterministic, balanced builds.

---

## 1. Rebuilt Dataset Distribution

- **Secure builds (Category 1)**: 100
- **Low-risk builds (Category 2)**: 100
- **Boundary-risk builds (Category 3)**: 100
- **Moderate-risk builds (Category 4)**: 100
- **High-risk builds (Category 5)**: 100

---

## 2. Classification Metrics Comparison Table

| Model / Configuration | TP | FP | TN | FN | Accuracy | Security-Recall | Precision | F1-Score | MCC | FPR | FNR |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Model G (Proposed)** | 94 | 0 | 339 | 67 | 86.60% | 58.39% | 100.00% | 0.7373 | 0.6982 | 0.00% | 41.61% |
| **Baseline 1 (Worst CVSS)** | 100 | 0 | 339 | 61 | 87.80% | 62.11% | 100.00% | 0.7663 | 0.7255 | 0.00% | 37.89% |
| **Baseline 2 (Raw CVSS sum)** | 109 | 5 | 334 | 52 | 88.60% | 67.70% | 95.61% | 0.7927 | 0.7376 | 1.47% | 32.30% |
| **Baseline 3 (Ind. Scanner Gates)** | 161 | 86 | 253 | 0 | 82.80% | 100.00% | 65.18% | 0.7892 | 0.6975 | 25.37% | 0.00% |
| **Baseline 4 (Severity Count)** | 126 | 28 | 311 | 35 | 87.40% | 78.26% | 81.82% | 0.8000 | 0.7085 | 8.26% | 21.74% |
| **Baseline 5 (Equal-weight MD-SRI)** | 93 | 0 | 339 | 68 | 86.40% | 57.76% | 100.00% | 0.7323 | 0.6936 | 0.00% | 42.24% |
| **Ablation 2 (No Severity Weight)** | 2 | 0 | 339 | 159 | 68.20% | 1.24% | 100.00% | 0.0245 | 0.0920 | 0.00% | 98.76% |
| **Ablation 3 (No Deduplication)** | 94 | 0 | 339 | 67 | 86.60% | 58.39% | 100.00% | 0.7373 | 0.6982 | 0.00% | 41.61% |
| **Ablation 4 (No Size Norm)** | 131 | 57 | 282 | 30 | 82.60% | 81.37% | 69.68% | 0.7507 | 0.6227 | 16.81% | 18.63% |

---

## 3. Statistical Significance (McNemar's Chi-squared Test vs Model G)

McNemar's test is used to assess if the difference in classification correctness between MD-SRI Model G and alternative models is statistically significant (df=1, alpha=0.05).

- **vs Baseline 1 (Worst CVSS)**: Chi2: 5.0417, p-value: 0.02474 (STATISTICALLY SIGNIFICANT (p < 0.05)) [discordant pairs: G+/Other- = 0, G-/Other+ = 6]
- **vs Baseline 2 (Raw CVSS sum)**: Chi2: 4.5125, p-value: 0.03365 (STATISTICALLY SIGNIFICANT (p < 0.05)) [discordant pairs: G+/Other- = 5, G-/Other+ = 15]
- **vs Baseline 3 (Ind. Scanner Gates)**: Chi2: 2.2369, p-value: 0.1347 (Not Significant (p >= 0.05)) [discordant pairs: G+/Other- = 86, G-/Other+ = 67]
- **vs Baseline 4 (Severity Count)**: Chi2: 0.2042, p-value: 0.6514 (Not Significant (p >= 0.05)) [discordant pairs: G+/Other- = 28, G-/Other+ = 32]
- **vs Baseline 5 (Equal-weight)**: Chi2: 0.2500, p-value: 0.6171 (Not Significant (p >= 0.05)) [discordant pairs: G+/Other- = 1, G-/Other+ = 0]
- **vs Ablation 2 (No Severity Weight)**: Chi2: 91.0027, p-value: 0 (STATISTICALLY SIGNIFICANT (p < 0.05)) [discordant pairs: G+/Other- = 92, G-/Other+ = 0]
- **vs Ablation 3 (No Deduplication)**: Chi2: 0.0000, p-value: 1 (Not Significant (p >= 0.05)) [discordant pairs: G+/Other- = 0, G-/Other+ = 0]
- **vs Ablation 4 (No Size Norm)**: Chi2: 4.0452, p-value: 0.0443 (STATISTICALLY SIGNIFICANT (p < 0.05)) [discordant pairs: G+/Other- = 57, G-/Other+ = 37]

---

## 4. Key Findings

1. **Circularity Removal**:
   By using an independent exploitability flag '[EXPLOITABLE: true]' in vulnerability descriptions as the ground truth, the dataset circularity has been successfully removed. The models now face a realistic classification task where high CVSS sum does not automatically mean ground-truth BLOCK.
   
2. **Balanced Performance Assessment**:
   Unlike the previous unbalanced synthetic dataset (where TN was ~0), the rebuilt corpus presents 200 secure/low-risk builds and 100 boundary builds. This allows meaningful assessment of Matthews Correlation Coefficient (MCC) and false positive/negative rates.
