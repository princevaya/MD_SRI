# REST API Reference

Base URL: `http://localhost:9091`

## `GET /health`

Health check endpoint.

**Response (`200 OK`)**:
```json
{
  "status": "healthy"
}
```

## `GET /dashboard`

Renders the interactive HTML metrics dashboard (`templates/dashboard.html`) for the most recent evaluation.

## `POST /evaluate`

Evaluates security scanner reports and returns a policy decision.

### Authentication

If `API_TOKEN` is set in the environment, requests must include:
```http
Authorization: Bearer <API_TOKEN>
```

### Option A: `multipart/form-data` (Recommended for CI/CD)

Upload scanner reports directly (10 MB max per file / request):

```bash
curl -X POST http://localhost:9091/evaluate \
  -F "project=my-service" \
  -F "environment=production" \
  -F "build=104" \
  -F "sonar=@reports/sonar.json" \
  -F "dependency=@reports/dependency.json" \
  -F "trivy=@reports/trivy.json"
```

Optional form fields: `loc`, `dependencies`, `containers`, `repository`, `commit`, `branch`, `commit-date`.

### Option B: `application/json` (Metadata Only)

Local file paths (`sonar`, `dependency`, `trivy`) in JSON payloads are **blocked (`400 Bad Request`)** to prevent path traversal. JSON requests are only valid when required scan dimensions are satisfied or `allow_empty_required_dimensions: true` is configured.

### Response Payload (`200 OK`)

```json
{
  "project": "my-service",
  "build": "104",
  "environment": "production",
  "decision": "PASS",
  "overall_score": 0,
  "threshold": 8,
  "reason": "PASS: Overall MD-SRI score (0.00) is within size-aware production threshold (8.00).",
  "metrics": {
    "sast_score": 0,
    "sca_score": 0,
    "container_score": 0,
    "counts": { "critical": 0, "high": 0, "medium": 0, "low": 0 }
  },
  "scan_status": {
    "sast": "EMPTY_VALID_REPORT",
    "sca": "EMPTY_VALID_REPORT",
    "container": "EMPTY_VALID_REPORT"
  },
  "deployment_allowed": true,
  "policy_version": ""
}
```
