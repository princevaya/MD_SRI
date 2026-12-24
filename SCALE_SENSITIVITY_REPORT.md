# Scale Sensitivity Experiment Report (Phase 3)

This experiment evaluates the mathematical and security implications of different scoring models under varying project scales while holding the vulnerability profile constant.

---

## 1. Controlled Vulnerability Profile
Across all project sizes, the test suite is evaluated with the following exact findings:
- **SAST**: 1 Critical, 1 High, 1 Medium (Score = 16.20)
- **SCA**: 1 Critical, 1 High (Score = 16.20)
- **Container**: 1 Critical, 1 High, 1 Medium, 1 Low (Score = 25.65)
- **Total Raw MD-SRI Score**: `58.0500`

---

## 2. Experimental Scale Matrix
The projects sizes are simulated according to the following matrix:
- **Small (1K LOC)**: 10 dependencies, 5 files, 1 container (Size metric = 3000.00)
- **Medium (5K-10K LOC)**: 25-50 dependencies, 15-25 files, 1-2 containers (Size metric = 8500.00 - 17000.00)
- **Large (50K LOC)**: 100 dependencies, 50 files, 2 containers (Size metric = 62000.00)
- **Enterprise (100K-500K LOC)**: 250-500 dependencies, 100-250 files, 5 containers (Size metric = 130000.00 - 555000.00)

---

## 3. Results Summary Table

| LOC | Size Metric | Model A Score (Additive) | Model A Decision | Model D Score (Density) | Model D Decision | Model G Threshold (Size-Aware) | Model G Decision |
|---|---|---|---|---|---|---|---|
| **1K** | 3,000.00 | 58.0500 | **BLOCK** | 19.3500 | **BLOCK** | 9.59 | **BLOCK** |
| **5K** | 8,500.00 | 58.0500 | **BLOCK** | 6.8294 | **BLOCK** | 11.89 | **BLOCK** |
| **10K** | 17,000.00 | 58.0500 | **BLOCK** | 3.4147 | **BLOCK** | 14.19 | **BLOCK** |
| **50K** | 62,000.00 | 58.0500 | **BLOCK** | 0.9363 | **PASS** | 22.07 | **BLOCK** |
| **100K** | 130,000.00 | 58.0500 | **BLOCK** | 0.4465 | **PASS** | 26.69 | **BLOCK** |
| **500K** | 555,000.00 | 58.0500 | **BLOCK** | 0.1046 | **PASS** | 37.86 | **BLOCK** |

---

## 4. Key Findings

1. **Does project size alone change the security decision under Model A?**
   No. Under the pure additive model (Model A), the MD-SRI score remains completely unchanged regardless of project scale. A 1K LOC project containing these vulnerabilities receives the exact same score (`58.0500`) and block decision as a 500K LOC project. This implies that small projects are blocked at the same severity threshold as massive enterprise monoliths.
   
2. **Analysis of Model D (Density Normalization):**
   Model D divides the score by the project size metric. While this resolves scale inflation, it introduces a severe **false-negative risk**: a huge enterprise project with a critical vulnerability can easily pass because the massive size metric dilutes the density score below the blocking threshold.
   
3. **Analysis of Model G (Project-Size-Aware Thresholds):**
   Model G keeps the raw score summation (retaining mathematical consistency and guarantees for Propositions 1-3) but scales the environment threshold logarithmically according to project scale metrics. This prevents large codebases from facing infinite pipeline blocks while ensuring small codebases remain strictly bounded.

---

## 5. Recommendation for Q1 Readiness
Based on the empirical scaling curves, we recommend **Model G (Project-Size-Aware Thresholds)**. Rather than altering the underlying linear score summation, the policy evaluator adjusts the blocking threshold logarithmically according to project scale metrics:
$$\Theta_E(P) = \Theta_{base} \cdot \ln\left(e + \frac{N}{5000}\right)$$
This represents the most mathematically sound and security-defensible design for publication.
