# MD-SRI Security Model

## Fail-Closed Policy Evaluation

MD-SRI treats missing, corrupted, or unverified security evidence as an evaluation failure rather than a silent pass:
- Any required scan dimension (`sast`, `sca`, `container`) in `MISSING`, `INVALID`, or `FAILED` state produces `EVALUATION_ERROR` (CLI exit code `2`).
- Out-of-range CVSS scores (`< 0.0`, `> 10.0`, `NaN`, `Inf`) or unknown severity strings return parser errors and trigger `EVALUATION_ERROR`.
- When `enforce_immutable_digests: true`, container findings with `ArtifactIdentity` lacking `@sha256:` trigger `EVALUATION_ERROR`.

## API & Runtime Hardening

- **Path Traversal Prevention**: `POST /evaluate` with `application/json` rejects local file paths (`sonar`, `dependency`, `trivy`); reports must be uploaded via `multipart/form-data`.
- **Payload Limits**: Request bodies and uploaded scanner reports are capped at 10 MB.
- **Constant-Time Authentication**: When `API_TOKEN` is configured, Bearer tokens are compared using `crypto/subtle.ConstantTimeCompare`.
- **Non-Root Container**: `Dockerfile` runs the binary as an unprivileged `mdsri` user.
- **No Secrets in Version Control**: `.env` is excluded via `.gitignore`; `.env.example` provides safe defaults.

## Known Limitations

- `GET /dashboard` displays the latest in-memory evaluation result and does not require `API_TOKEN`; deploy behind a reverse proxy or internal network if dashboard access must be restricted.
- SQLite telemetry (`database/mdsri.db`) stores project/repository names and vulnerability summaries; avoid passing sensitive internal URLs in `--repository` if exports will be published.
