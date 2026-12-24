# Security Policy

## Supported Versions

MD-SRI is currently in pre-1.0 active development (`0.9.0-dev`). Security fixes are applied to the `main` branch and the latest tagged release.

| Version | Supported |
| :--- | :---: |
| `main` | Yes |
| `< 0.9.0` | No |

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security issue in MD-SRI (for example, parser crashes on untrusted scanner reports, path traversal, authentication bypass, or policy bypasses):

1. **Do not open a public GitHub issue** for unpatched security vulnerabilities.
2. Report the issue privately via GitHub Security Advisories on `https://github.com/princevaya/MD_SRI/security/advisories/new` (or contact the repository maintainer directly through GitHub).
3. Include:
   - A clear description of the vulnerability and potential impact.
   - Steps to reproduce or a minimal proof-of-concept payload.
   - Affected file paths, Go version, and configuration.

## Response Expectations

- **Acknowledgment**: Within 72 hours of report receipt.
- **Triage & Fix Plan**: Within 7 days for confirmed vulnerabilities.
- **Disclosure**: Coordinated disclosure after a fix is merged and released.

## Security Design Practices

MD-SRI is built with a fail-closed security model:
- Local file path loading via JSON REST requests is disabled to prevent path traversal.
- Request body and multipart uploads are bounded to 10 MB.
- `API_TOKEN` authentication uses constant-time comparison (`crypto/subtle.ConstantTimeCompare`).
- Missing, invalid, or malformed required scanner reports fail closed to `EVALUATION_ERROR`.
- Docker images run as a non-root user (`mdsri`).
