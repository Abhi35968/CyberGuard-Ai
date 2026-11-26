# Five-minute CyberGuard AI demo

Use a local API, dashboard, and migrated PostgreSQL database. Register a sample application before presenting if the public feeds are slow. Keep a previously analyzed scan as a fallback and describe its evidence retrieval date.

| Time | Action |
| --- | --- |
| 0:00–1:00 | Register **Order Worker** as high criticality, production, and internet exposed. Import `fixtures/sboms/order-worker.cdx.json`. Show the component and direct dependency counts. |
| 1:00–2:00 | Analyze vulnerabilities. Point out which enrichment sources responded and where source data is unavailable. Open the evidence for `lodash@4.17.20`, advisory `GHSA-29mw-wpgm-hmr9`. |
| 2:00–3:00 | Prioritize findings. Compare organizational risk, CVSS severity, and EPSS probability. Open the risk explanation and show the declared `order-worker → lodash` path. |
| 3:00–4:15 | Start an investigation and inspect a specialist result, its supporting evidence, and the advisory-specific upgrade candidate. Show any remaining advisory matches and engineering validation steps. |
| 4:15–5:00 | Record a review decision and reopen it from history. Point out that live ML is deferred and the review leaves implementation with the engineering team. |
