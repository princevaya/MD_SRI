# Configuration Guide

MD-SRI is configured via a YAML policy file (default: `configs/config.yaml`) and optional environment variables (loaded from `.env` if present).

## YAML Policy Reference (`configs/config.yaml`)

- `severity_weights`: Multipliers applied to each finding's `NumericSeverity` (`critical: 4.0`, `high: 2.0`, `medium: 1.0`, `low: 0.25`). Must be non-negative.
- `category_weights`: Dimension weights (`sast`, `sca`, `container`). Must sum to `1.0` (±0.01).
- `environments`: Map of environment names to `{ threshold: <float> }`. Standard environments must satisfy `development >= testing >= staging >= production`.
- `veto_policies`:
  - `veto_on_critical`: Immediately `BLOCK` if any Critical finding exists.
  - `veto_on_high`: Immediately `BLOCK` if any High finding exists.
- `severity_boundaries`: Numeric CVSS thresholds (`critical >= high >= medium >= low`, within `[0.0, 10.0]`).
- `default_numeric_severities`: Fallback numeric scores when a scanner omits CVSS. Must fall within their respective `severity_boundaries` bands.
- `required_scan_dimensions`: List of required dimensions (`sast`, `sca`, `container`). If intentionally empty, `allow_empty_required_dimensions: true` must be set.
- `enforce_immutable_digests`: When `true`, container findings with `ArtifactIdentity` must include `@sha256:`.
- `policy_version`: Optional string recorded in evaluation outputs and telemetry.

## Environment Variables

See `.env.example`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `9091` | REST API server listening port |
| `API_TOKEN` | *(empty)* | Optional Bearer token required for `POST /evaluate` |
| `SLACK_ENABLED` | `true` (config) | Set `"true"`/`"1"` or `"false"` to override `slack_enabled` |
| `SLACK_WEBHOOK_URL` | *(empty)* | Overrides `slack_webhook_url` from YAML |
| `LOG_FORMAT` | `console` | Set to `json` for structured JSON logs on stderr |
| `MDSRI_DATA_SOURCE` | `real` | Provenance label (`real`, `synthetic`, `demo`, `test`) recorded in telemetry |
