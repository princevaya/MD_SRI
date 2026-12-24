# MD-SRI Data Leakage Security Audit Report (Phase 15)

This report documents the security audit performed on the MD-SRI Engine to ensure that no sensitive data (tokens, source code paths, credentials) is leaked via HTTP responses, log streams, or local telemetry.

---

## 1. Audit Scope & Verification Results

### A. API Token & Header Exposure
- **Vulnerability**: Authorization tokens or secret keys logged or printed to output streams during validation checks.
- **Verification**: In `internal/server/server.go`, the authentication middleware checks the `Authorization` header bearer token using:
  ```go
  authHeader := c.Get(fiber.HeaderAuthorization)
  ```
  If unauthorized, it logs a warning without logging the header value itself:
  ```go
  log.Warn().Msg("Unauthorized attempt to access /evaluate REST endpoint")
  ```
  No credentials, bearer tokens, or environment keys are ever logged.
- **Status**: **SECURE**

### B. Source Code Local Directory Paths Exposure
- **Vulnerability**: Internal repository file system paths leaked to API response payloads, exposing file structures to potential attackers.
- **Verification**: The returned JSON structure for POST `/evaluate` is mapped to the `models.EvaluationResponse` struct:
  - It includes overall score, veto triggers, policy version, and aggregate metrics.
  - It explicitly **excludes** the raw finding details or `ToolReport` struct findings list.
  - No code location details, component paths, line numbers, or filenames are returned to the REST API caller.
- **Status**: **SECURE**

### C. Database Credentials & SQLite Security
- **Vulnerability**: Cleartext database passwords or connection string parameters leaked in error logs or environment variables.
- **Verification**: MD-SRI uses a localized SQLite database:
  - File path: `database/mdsri.db` (or shared memory `file::memory:?cache=shared` in tests).
  - No remote connection strings or network credentials are required.
- **Status**: **SECURE**

---

## 2. Recommendation
Maintain the segregation between the internal telemetry database (which correctly records detailed findings for security dashboards) and the REST response payload (which only returns the pass/block decision and aggregate score).
