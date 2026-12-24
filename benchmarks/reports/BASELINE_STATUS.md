# MD-SRI Benchmark Baseline Status

**Last Updated**: 2026-12-24

## Verified Baseline (6 Public Repositories)

Six public repositories have been evaluated in `reproducibility/real_world_validation/`:
- `spring-petclinic` (Java) — Score `11.1675`, Model G Threshold `12.5193` -> `PASS`
- `juice-shop` (Node.js/TypeScript) — Score `67.0300`, Model G Threshold `20.5247`, 3 Critical -> `BLOCK` (Veto)
- `flask-realworld` (Python) — Score `3.7500`, Model G Threshold `10.6002` -> `PASS`
- `django-realworld` (Python) — Score `11.5000`, Model G Threshold `11.4736` -> `BLOCK` (Threshold)
- `golang-gin-realworld` (Go) — Score `3.6000`, Model G Threshold `10.6553` -> `PASS`
- `podinfo` (Go) — Score `0.1500`, Model G Threshold `13.3330` -> `PASS`

## 24-Repository Expansion Status

- `benchmarks/config/repositories.yaml` defines 24 public open-source repositories (the 6 verified above + 18 additional targets).
- The 18 additional repositories are currently marked `pending_scan` because SonarQube, OWASP Dependency-Check, and Trivy scanner binaries/servers are not installed in this local audit environment.
- No synthetic or fabricated results have been generated for the 18 pending repositories.
