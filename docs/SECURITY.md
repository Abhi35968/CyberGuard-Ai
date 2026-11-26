# Local security boundary

Run Vite and FastAPI on loopback. The API validates the request host and requires same-origin metadata for browser mutations. Vite proxies the browser’s API calls without enabling cross-origin access. Local command-line clients can call the API directly. Any process that can reach the local API can still act as the operator. Review names are self-reported. An internet-facing or multi-user deployment requires authentication, authorization, TLS, and a deployment-specific trust configuration.

## SBOM and advisory input

- Upload receipt is time- and size-limited. The parser bounds component, edge, and JSON structure counts before CycloneDX schema validation. Files are parsed as JSON and are never installed or executed. The API records a basename and digest as metadata.
- SQLAlchemy binds query parameters. PostgreSQL connection, pool, statement, and lock waits have time limits. Responses suppress database exception details and omit submitted values from validation errors.
- OSV receives exact public-registry npm and PyPI package coordinates. Optional enrichment uses public CVE identifiers. Evidence links represent stored source records and can lead to external sites. A dependency path shows an observed SBOM relationship. Runtime reachability stays unknown.

## Hosted synthesis and review

- Keep API keys in the backend environment. The default investigation provider is disabled. Hosted synthesis receives allowlisted codes and opaque citation tokens. Its output is schema-validated against the allowed codes and citations. It has no shell, database, or code-execution tools.
- Deterministic evidence and risk records remain authoritative. The offline ML evaluation is displayed separately. Review records document a decision for engineering follow-up. Package manifests and deployments remain under engineering control.
