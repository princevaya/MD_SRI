# Research Paper Mathematical Traceability Map (Phase 16)

This document maps the mathematical definitions, equations, and algorithmic claims in the MD-SRI research paper to their concrete code implementation in the Go repository.

---

## Traceability Mapping Matrix

| Research Paper Entity | Mathematical Notation | Implementing Go Code Symbol | Location |
|---|---|---|---|
| **Dimension Score** | $S_k = \sum_{v \in F_k} c(v) \cdot w(v)$ | [`CalculateToolScore`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/calculator/calculator.go#L10) | `internal/calculator/calculator.go` |
| **Overall Security Index** | $\text{MD-SRI} = \sum_{k} W_k \cdot S_k$ | [`CalculateMDSRI`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/calculator/calculator.go#L32) | `internal/calculator/calculator.go` |
| **Redundancy Bound Delta** | $\delta = c_{min} \cdot w_{crit} \cdot W_{min}$ | [`CalculateVetoRedundancyDelta`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/evaluator.go#L13) | `internal/evaluator/evaluator.go` |
| **Veto Redundancy Check** | $\Theta_E(P) < \delta$ | `calcDetails.VetoRedundant = thresholdG < delta` | [`internal/evaluator/evaluator.go`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/evaluator.go#L112) |
| **Size-Aware Threshold** | $\Theta_E(P) = \Theta_{base} \cdot \ln\left(e + \frac{N}{5000}\right)$ | `thresholdG = baseThreshold * math.Log(math.E+N/5000.0)` | [`internal/evaluator/evaluator.go`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/evaluator.go#L104) |
| **Project Scale Metric** | $N = \text{LOC} + \text{Deps} \cdot 100 + \text{Containers} \cdot 1000$ | `N := loc + deps*100.0 + containers*1000.0` | [`internal/evaluator/evaluator.go`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/evaluator.go#L103) |
| **Canonical Finding Identity** | Key = $\text{Hash}(\text{Case 1-5})$ | [`GenerateCanonicalKey`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/deduplicator.go#L13) | `internal/evaluator/deduplicator.go` |
| **Attribution & Provenance** | Option A (Primary-source) | [`DeduplicateAndAttribute`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/deduplicator.go#L53) | `internal/evaluator/deduplicator.go` |
| **Score Resolution (CVSS)** | $\text{CVSS}_{resolved} = \max(\text{CVSS}_{scanners})$ | `if f.NumericSeverity > existing.NumericSeverity { ... }` | [`internal/evaluator/deduplicator.go`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/deduplicator.go#L95) |

---

## Proof & Verification of Properties

1. **Property 1 (Non-negativity)**: Verified mathematically by the fact that $c(v) \ge 0$ and $w(v) \ge 0$ (enforced by config constraints). Checked programmatically via property tests in [`internal/evaluator/property_test.go:TestProperty_NonNegativity`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/property_test.go#L44).
2. **Property 2 (Monotonicity)**: Adding findings to $F_k$ only accumulates positive terms in $S_k$. Verified programmatically in [`internal/evaluator/property_test.go:TestProperty_Monotonicity`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/property_test.go#L64).
3. **Property 3 (Veto Dominance)**: Vetoes immediately bypass evaluation scores and force a `BLOCK` outcome, protecting against mathematical scoring edge-cases. Verified programmatically in [`internal/evaluator/property_test.go:TestProperty_VetoDominance`](file:///c:/Users/Lenovo/OneDrive/Desktop/MD-SRI%20engine/internal/evaluator/property_test.go#L125).
