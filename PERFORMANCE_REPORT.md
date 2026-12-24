# MD-SRI Performance & Scalability Benchmark Report (Phase 14)

This report documents the performance latencies of the MD-SRI evaluation engine and deduplication routine as finding scale grows from 100 to 100,000 findings.

---

## 1. Benchmark Results Table

| Finding Count | Deduplication Latency | Total Evaluation Latency | Throughput (findings/sec) |
|---|---|---|---|
| **100** | 0.00 ms (approx 350 μs) | 0.50 ms | 200,803.21 |
| **500** | 3.50 ms | 4.00 ms | 124,975.00 |
| **1,000** | 3.50 ms | 4.00 ms | 250,068.77 |
| **5,000** | 13.00 ms | 14.70 ms | 340,066.65 |
| **10,000** | 28.00 ms | 31.44 ms | 318,082.35 |
| **50,000** | 185.00 ms | 202.80 ms | 246,551.85 |
| **100,000** | 430.00 ms | 473.27 ms | 211,297.98 |

---

## 2. Key Observations

1. **Linear Scaling Behavior**: The deduplication and evaluation latencies scale linearly ($O(N)$) with finding count. This is because the deduplication key generation and lookup operations use Go's hash maps ($O(1)$ lookup time).
2. **Production Suitability**: Even at extreme enterprise scales of 100,000 findings (far exceeding typical pipeline sizes), the entire policy evaluation completes in less than a second (473 ms), validating its suitability as a blocking CI/CD gateway.
3. **Deduplication Dominance**: Deduplication accounts for approximately 90% of the total policy evaluation runtime, confirming that score calculation and threshold comparison are negligible overheads.
