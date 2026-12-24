# STRIDE Threat Model for MD-SRI Engine & REST API (Phase 12)

This document presents a structured STRIDE threat model for the MD-SRI vulnerability-evaluation engine and its HTTP server.

---

## Threat Matrix

| STRIDE Category | Specific Threat | Affected Component | Severity | Mitigation Strategy | Verification / Test Case |
|---|---|---|---|---|---|
| **Spoofing** | Attacker bypasses pipeline gate by forging requests to the `/evaluate` endpoint. | REST API Router | High | Enforce API Token Authentication (Bearer token checked against `API_TOKEN` environment variable). | `TestEvaluate_APITokenAuth` |
| **Spoofing** | Attacker spoofs container image references using mutable tags (e.g. `node:latest`) to bypass scanner gates. | Policy Evaluator | High | Enforce immutable container digests (requiring `@sha256:`) in Trivy container reports. | `TestEvaluatePolicy_ImmutableContainerDigest` |
| **Tampering** | Attacker tampers with config file parameters in flight. | Configuration Loader | Medium | File validation check (`ValidateConfig`) enforces strict policy boundaries and threshold hierarchies. | `TestEvaluatePolicy_InvalidPolicyHierarchy` |
| **Repudiation** | Attacker claims a build decision was changed arbitrarily. | Database / History Service | Medium | All policy evaluations, thresholds, scores, and raw byte reports are logged to an immutable GORM SQLite database. | `SaveEvaluation` database transaction verification. |
| **Information Disclosure** | Attacker reads sensitive vulnerability details (CVEs) in transit. | HTTP Transport Layer | Medium | Enforce HTTPS/TLS for REST API endpoints and dashboard connections. | Deployment deployment configurations check (TLS enforcement). |
| **Denial of Service** | Attacker uploads huge payloads (e.g. 500MB) to cause server memory exhaustion. | HTTP Server / Middleware | High | Enforce 10MB global payload limits (BodyLimit) and explicit form file size checks in server middleware. | Server middleware configuration tests. |
| **Elevation of Privilege** | Path traversal vulnerability via malicious upload filenames to access arbitrary host files. | Parser / Upload Handler | High | Disabled local file path loading inside JSON API payloads. All multipart uploads are processed entirely in-memory. | REST path traversal audit test case. |
