import { expect, test } from '@playwright/test';
import type { Page } from '@playwright/test';

const osvId = 'GHSA-29mw-wpgm-hmr9';
const cve = 'CVE-2020-28500';
const application = {
  id: 'test-app', name: 'Order worker', description: null,
  criticality: 'high', environment: 'production', internet_exposed: false,
};
const scan = { id: 'test-scan', status: 'completed', original_filename: 'order-worker.cdx.json', created_at: '2026-11-25T10:00:00Z' };
const coverage = { cve_count: 1, available: { kev: 1, nvd: 1, epss: 1 }, vulnerabilities_without_cve: 0, incomplete: false };
const summary = {
  status: 'completed', analysis_timestamp: '2026-11-25T10:01:00Z', components_analyzed: 2,
  components_skipped: 0, vulnerabilities_detected: 1, severity_counts: { medium: 1 },
  kev_count: 0, enrichment_coverage: coverage, source_failures: {},
  component_outcomes: { vulnerability_found: 1, no_vulnerability_found: 1 },
};
const finding = {
  id: 'test-finding', vulnerability_id: osvId, identifiers: { osv: [osvId], cve: [cve], ghsa: [osvId] },
  package_name: 'lodash', package_version: '4.17.20', package_ecosystem: 'npm', severity: 'medium',
  kev: false, epss: 0.1234, match_status: 'confirmed',
};
const trace = {
  relationship: 'direct', depth: 1, observed_depth: 1, path_count: 1,
  graph_complete: true, cyclic_path_region: false, path_count_overflow: false,
  shortest_path: [
    { component_id: 'root', name: 'order-worker', version: '1.0.0', bom_ref: 'root' },
    { component_id: 'component', name: 'lodash', version: '4.17.20', bom_ref: 'lodash' },
  ],
};
const assessment = {
  id: 'test-assessment', finding_id: finding.id, vulnerability_id: osvId, identifiers: finding.identifiers,
  package_name: finding.package_name, package_version: finding.package_version,
  advisory_severity: 'medium', cvss: { score: 5.3, version: '3.1', severity: 'MEDIUM', cve },
  epss: finding.epss, kev: false, source_listed_fix: true, previously_confirmed: false,
  stale_evidence_sources: [], missing: ['internet_exposure'],
  score: 44.1, priority: 'medium', policy_version: 'cg-risk-1.0',
  explanation: 'CVSS base score 5.3. Direct dependency. Policy defaults apply to internet_exposure.',
  scored_at: '2026-11-25T10:02:00Z',
  context: { application_id: 'test-app', application_name: 'Order worker', criticality: 'high', environment: 'production', internet_exposed: null },
  impact: { local: trace, affected_application_count: 2, shared: true, applications: [
    { application_id: 'test-app', application_name: 'Order worker', scan_id: 'test-scan', occurrences: 1, path: trace },
    { application_id: 'peer-app', application_name: 'Checkout API', scan_id: 'peer-scan', occurrences: 1, path: trace },
  ] },
};

function resultPage(items: unknown[]) {
  return { total: items.length, limit: 50, offset: 0, items };
}

async function installMock(page: Page, unavailable: boolean, mixed = false) {
  let started = false;
  let polls = 0;
  let prioritized = false;

  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    const ecosystem = url.searchParams.get('ecosystem');
    const respond = (json: unknown, status = 200) => route.fulfill({ status, json });
    if (path.endsWith('/applications')) return respond([application]);
    if (path.endsWith('/applications/test-app/scans')) return respond(resultPage([scan]));
    if (path.endsWith('/test-scan/summary')) return respond({
      total_components: 2, total_dependency_edges: 2,
      direct_dependency_count: 2, transitive_dependency_count: 0, components_with_missing_versions: 0,
      ecosystem_distribution: { npm: 2 }, root_bom_ref: 'order-worker', has_cycles: false, warnings: [],
    });
    if (path.endsWith('/components') && mixed) {
      return respond(resultPage([
        { id: 'lodash', name: 'lodash', version: '4.17.20', ecosystem: 'npm', purl: 'pkg:npm/lodash@4.17.20' },
        { id: 'jinja2', name: 'jinja2', original_name: 'Jinja2', version: '3.1.4', ecosystem: 'pypi', purl: 'pkg:pypi/jinja2@3.1.4' },
      ].filter((component) => !ecosystem || component.ecosystem === ecosystem)));
    }
    if (path.endsWith('/components') || path.endsWith('/dependencies')) return respond(resultPage([]));
    if (path.endsWith('/analyze') && route.request().method() === 'POST') {
      started = true;
      return respond({ ...summary, status: 'running' }, 202);
    }
    if (path.endsWith('/vulnerability-summary')) {
      if (!started) return respond({ ...summary, status: 'not_started' });
      if (++polls === 1) return respond({ ...summary, status: 'running' });
      return respond(unavailable ? {
        ...summary, status: 'unavailable', vulnerabilities_detected: null, severity_counts: null, kev_count: null,
        components_analyzed: 0, component_outcomes: { external_api_unavailable: 2 },
        enrichment_coverage: { ...coverage, cve_count: 0, available: {} },
        source_failures: { osv: ['Request timed out.'] },
      } : summary);
    }
    if (path.endsWith('/findings')) return respond(resultPage(unavailable ? [] : [
      ...(!ecosystem || ecosystem === 'npm' ? [finding] : []),
      ...(mixed && (!ecosystem || ecosystem === 'pypi') ? [{
        ...finding, id: 'test-pypi', package_name: 'jinja2', package_version: '3.1.4', package_ecosystem: 'PyPI',
        vulnerability_id: 'GHSA-q2x7-8rv6-6q7h', identifiers: { osv: ['GHSA-q2x7-8rv6-6q7h'], cve: [], ghsa: [] },
      }] : []),
    ]));
    if (path.endsWith('/prioritize') && route.request().method() === 'POST') prioritized = true;
    if (path.endsWith('/risk-summary') || path.endsWith('/prioritize')) return respond({
      total_findings: 1, assessed_findings: prioritized ? 1 : 0,
      priority_counts: { critical: 0, high: 0, medium: prioritized ? 1 : 0, low: 0 },
      kev_findings: 0, affected_application_count: prioritized ? 2 : null,
      policy_version: 'cg-risk-1.0', highest_priority_findings: prioritized ? [assessment] : [],
    });
    if (path.endsWith('/prioritized-findings')) return respond(resultPage(prioritized ? [assessment] : []));
    if (path.endsWith('/ml/model-info')) return respond({
      version: 'test-offline-model', trained_at: '2026-11-25T10:02:00Z',
      status: 'offline_evaluation', available: false, target: 'KEV addition within 90 days',
      validated_epss_version: 'v2025.03.14', features: { epss: 'Dated EPSS' },
      partitions: { test: { rows: 100, positive: 2, negative: 98, start: '2026-02-01', end: '2026-05-01' } },
      review_budget_per_month: 100, deployment_notes: ['Current score inputs are outside the validated EPSS version.'],
      evaluation: { logistic_regression: {
        average_precision: 0.1028, pr_auc: 0.10, roc_auc: 0.60,
        precision_at_k: 0.0075, recall_at_k: 0.25, f1: 0.01, ndcg_at_k: 0.24, brier: 0.00058,
      } },
      feature_importance: { logistic_regression: [{ feature: 'epss_percentile', value: 0.95 }] },
    });
    if (path.endsWith('/ml-summary')) return respond({
      ...resultPage([{
        finding_id: finding.id, vulnerability_id: osvId, package_name: finding.package_name,
        package_version: finding.package_version, status: 'unavailable', ranking_score: null,
        model_version: 'test-offline-model', deterministic_risk_score: prioritized ? 44.1 : null,
        deterministic_policy_version: prioritized ? 'cg-risk-1.0' : null, reasons: ['Outside validated scope.'],
      }]),
      model_available: false, model_version: 'test-offline-model', reasons: ['Outside validated scope.'],
    });
    if (path.endsWith('/risk-assessment')) return respond({
      ...resultPage([{
        ...assessment, policy: { version: 'cg-risk-1.0' }, factors: [
          { key: 'cvss', value: 5.3, normalized: 0.53, weight: 25, points: 13.25, missing: false, reason: 'CVSS base score 5.3', evidence_ids: ['test-evidence'] },
        ],
      }]),
      current_assessment_id: assessment.id,
    });
    if (path.endsWith('/findings/test-finding')) return respond({
      ...finding, summary: 'Mocked lodash advisory', details: 'Test-only source content',
      fixed_versions: ['4.17.21'],
      affected_ranges: [{ type: 'SEMVER', events: [{ introduced: '4.0.0' }, { fixed: '4.17.21' }] }],
      evidence: [{
        id: 'test-evidence', source: 'osv', url: 'https://api.osv.dev/v1/vulns/' + osvId,
        retrieved_at: '2026-11-25T10:01:00Z', source_timestamp: '2021-02-15T00:00:00Z',
        freshness: 'fresh', payload: { id: osvId },
      }],
    });
    throw new Error('Unexpected frontend request: ' + path);
  });
}

test('renders npm and PyPI and filters each paginated inventory independently', async ({ page }) => {
  await installMock(page, false, true);
  await page.goto('/');
  await page.getByRole('combobox', { name: 'Saved scans' }).selectOption('test-scan');
  const components = page.getByRole('region', { name: 'Components' });
  await expect(components.getByRole('row').filter({ hasText: 'jinja2' })).toContainText('PyPI');
  await expect(components.getByRole('row').filter({ hasText: 'lodash' })).toContainText('npm');
  const componentRequest = page.waitForRequest((request) => request.url().includes('/components?') && request.url().includes('ecosystem=pypi'));
  await components.getByRole('combobox', { name: 'Component ecosystem' }).selectOption('pypi');
  await componentRequest;
  await expect(components.getByRole('row').filter({ hasText: 'jinja2' })).toContainText('Declared as Jinja2');
  await expect(components.getByRole('row').filter({ hasText: 'lodash' })).toHaveCount(0);

  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  const findings = page.getByRole('table').filter({ has: page.getByRole('columnheader', { name: 'Identifiers', exact: true }) });
  await expect(findings.getByRole('row').filter({ hasText: 'jinja2' })).toContainText('PyPI');
  await expect(findings.getByRole('row').filter({ hasText: 'lodash' })).toContainText('npm');
  const findingRequest = page.waitForRequest((request) => request.url().includes('/findings?') && request.url().includes('ecosystem=npm'));
  await page.getByRole('combobox', { name: 'Findings ecosystem' }).selectOption('npm');
  await findingRequest;
  await expect(findings.getByRole('row').filter({ hasText: 'lodash' })).toBeVisible();
  await expect(findings.getByRole('row').filter({ hasText: 'jinja2' })).toHaveCount(0);
});

test('reopens a saved scan, starts analysis, and displays evidence', async ({ page }) => {
  await installMock(page, false);
  await page.goto('/');
  await page.getByLabel('Saved scans').selectOption('test-scan');
  await expect(page.getByRole('heading', { name: 'Scan inventory' })).toBeVisible();
  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  await expect(page.getByRole('button', { name: 'Analyzing…' })).toBeDisabled();
  await expect(page.getByText('Analysis complete', { exact: true })).toBeVisible();

  const finding = page.getByRole('row').filter({ hasText: cve });
  await expect(finding).toContainText(osvId);
  await expect(finding).toContainText('lodash');
  await expect(finding).toContainText('4.17.20');
  await expect(finding).toContainText('Not listed');
  await expect(finding).toContainText('12.34%');
  await finding.getByRole('button', { name: 'Inspect' }).click();
  const evidence = page.getByRole('region', { name: 'Finding evidence' });
  await expect(evidence.getByText('Source-listed fixed versions: 4.17.21')).toBeVisible();
  await expect(evidence.getByText(/^Retrieved /)).toBeVisible();
  await expect(evidence.getByRole('link', { name: 'OSV' })).toHaveAttribute('href', 'https://api.osv.dev/v1/vulns/' + osvId);
});

test('shows upstream failure without reporting a clean scan', async ({ page }) => {
  await installMock(page, true);
  await page.goto('/');
  await page.getByLabel('Saved scans').selectOption('test-scan');
  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  await expect(page.getByText('Detection source unavailable')).toBeVisible();
  await expect(page.getByText('OSV · Request timed out.')).toBeVisible();
  await expect(page.getByText('No confirmed findings are available for this run.')).toBeVisible();
  await expect(page.getByText('OSV returned no matching advisories for the analyzed components.')).toHaveCount(0);
});

test('prioritizes a scan, requests sorted rows, and shows the dependency path', async ({ page }) => {
  await installMock(page, false);
  await page.goto('/');
  await page.getByLabel('Saved scans').selectOption('test-scan');
  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  await page.getByRole('button', { name: 'Prioritize findings' }).click();
  const table = page.getByRole('table', { name: 'Prioritized findings' });
  const row = table.getByRole('row').filter({ hasText: osvId });
  await expect(row).toContainText('44.10');
  await expect(row).toContainText('5.3');
  await expect(row).toContainText('12.34%');
  await expect(row).toContainText('direct');
  await expect(row).toContainText('1 missing factor(s)');
  const sorted = page.waitForRequest((request) => request.url().includes('sort=cvss'));
  await table.getByRole('button', { name: 'CVSS base' }).click();
  await sorted;
  await expect(table.getByRole('columnheader', { name: 'CVSS base' })).toHaveAttribute('aria-sort', 'descending');
  await row.getByRole('button', { name: 'View risk' }).click();
  const detail = page.getByRole('region', { name: 'Risk assessment' });
  const path = detail.getByRole('list', { name: 'Shortest observed dependency path' });
  await expect(path).toContainText('order-worker');
  await expect(path).toContainText('lodash');
  await expect(detail.getByText('Checkout API', { exact: false })).toBeVisible();
  await expect(detail.getByText('13.25')).toBeVisible();
  await expect(detail.getByText('Missing information · Internet exposure')).toBeVisible();
});

test('shows offline ML results and preserves a separate deterministic score', async ({ page }) => {
  await installMock(page, false);
  await page.goto('/');
  await page.getByLabel('Saved scans').selectOption('test-scan');
  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  await page.getByText('Machine learning insights', { exact: true }).click();
  const section = page.getByRole('region', { name: 'Machine learning insights' });
  await expect(section.getByText('Live ML unavailable · test-offline-model')).toBeVisible();
  await expect(section.getByText('Current score inputs are outside the validated EPSS version.')).toBeVisible();
  await expect(section.getByRole('table', { name: 'Held-out model evaluation' })).toContainText('0.1028');
  const scores = section.getByRole('table', { name: 'Finding scores and ML availability' });
  await expect(scores).toContainText('Unassessed');
  await page.getByRole('button', { name: 'Prioritize findings' }).click();
  await expect(scores).toContainText('44.10 / 100');
  await expect(scores).toContainText('cg-risk-1.0');
  await expect(scores).toContainText('Unavailable');
  await expect(section.getByText('Current EPSS percentile · 0.950')).toBeVisible();
});

test('builds an investigation, opens evidence, and records human review', async ({ page }) => {
  await installMock(page, false);
  let attempts = 0;
  let polls = 0;
  let approved = false;
  const started = {
    id: 'test-investigation', finding_id: finding.id, status: 'pending', retry_of: null,
    created_at: '2026-11-25T10:03:00Z', updated_at: '2026-11-25T10:03:00Z',
    finished_at: null, error: null,
  };
  const recorded = {
    id: 'evidence:test-osv', source: 'osv', source_url: 'https://api.osv.dev/v1/vulns/' + osvId,
    record_id: osvId, retrieved_at: '2026-11-25T10:01:00Z',
    source_timestamp: null, stale: false, data: { aliases: [cve] }, supports: ['advisory_match', 'upgrade_1'],
  };
  const report = {
    asset: {
      context: assessment.context, package_name: finding.package_name, package_version: finding.package_version,
      package_ecosystem: 'npm', purl: 'pkg:npm/lodash@4.17.20', impact: assessment.impact,
    },
    intelligence: {
      vulnerability_id: osvId, identifiers: finding.identifiers, advisory_severity: 'medium',
      cvss: assessment.cvss, epss: finding.epss, kev: false, verified_fixed_versions: ['4.17.21'],
      verified_advisory: true,
    },
    risk: { score: assessment.score, policy_version: assessment.policy_version, priority: 'medium',
      explanation: 'Stored risk assessment.', factors: [] },
    ml: { available: false }, llm: { status: 'unavailable', detail: 'Hosted synthesis is disabled.' },
    confirmed_facts: [{ id: 'advisory_match', text: 'The stored advisory matches lodash@4.17.20.', evidence_ids: [recorded.id] }],
    interpretations: [{ id: 'use_stored_priority', text: 'Use the recorded score to guide review.', evidence_ids: [recorded.id] }],
    recommendations: [{
      id: 'upgrade_1', action: 'upgrade', title: 'Evaluate upgrade to 4.17.21 for this advisory',
      target_version: '4.17.21', verification: 'advisory_fixed', compatibility: 'unverified',
      validation_steps: ['Check package constraints and run engineering validation.'],
      evidence_ids: [recorded.id], related_advisories: [],
    }],
    next_steps: ['Assign an engineering owner.'], warnings: ['Runtime reachability remains unknown.'],
    evidence: [recorded],
  };
  const ready = {
    ...started, status: 'awaiting_review', request: { notes: null, retry_of: null },
    steps: [{ node: 'asset', position: 1, status: 'completed', result: {} }],
    report, review: null,
  };
  const reviewed = { ...ready, status: 'approved',
    review: { decision: 'approve', reviewer: 'Engineer', notes: 'Review staging checks.', reviewed_at: started.created_at },
  };
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/investigate')) {
      attempts += 1;
      return route.fulfill({ status: 202, json: started });
    }
    if (path.endsWith('/findings/test-finding/investigations')) {
      return route.fulfill({ json: resultPage(attempts ? [started] : []) });
    }
    if (path.endsWith('/investigations/test-investigation')) {
      return route.fulfill({ json: approved ? reviewed : ++polls === 1 ? { ...ready, status: 'running', report: null } : ready });
    }
    if (path.endsWith('/investigations/test-investigation/review')) {
      expect(route.request().postDataJSON()).toEqual({ decision: 'approve', reviewer: 'Engineer', notes: 'Review staging checks.' });
      approved = true;
      return route.fulfill({ json: reviewed });
    }
    await route.fallback();
  });

  await page.goto('/');
  await page.getByLabel('Saved scans').selectOption('test-scan');
  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  await page.getByRole('button', { name: 'Investigate', exact: true }).click();
  const panel = page.getByRole('region', { name: 'Agentic investigation' });
  await panel.getByRole('button', { name: 'Start investigation' }).click();
  await expect(panel.getByText('Running', { exact: true })).toBeVisible();
  await expect(panel.getByText('Awaiting human review', { exact: true })).toBeVisible();
  await panel.getByText('Workflow progress', { exact: false }).click();
  await expect(panel.getByText('Asset and dependency investigation · completed')).toBeVisible();
  await panel.getByText('Evaluate upgrade to 4.17.21 for this advisory', { exact: true }).click();
  await expect(panel.getByText('Advisory-listed fix for this finding · Compatibility unverified')).toBeVisible();
  await panel.getByText('Supporting evidence (1)').click();
  await panel.locator('.case-evidence summary').click();
  await expect(panel.getByRole('link', { name: 'Open source' })).toHaveAttribute('href', recorded.source_url);
  await panel.getByLabel('Reviewer name').fill('Engineer');
  await panel.getByLabel('Review decision').selectOption('approve');
  await panel.getByLabel('Review notes').fill('Review staging checks.');
  await panel.getByRole('button', { name: 'Record review' }).click();
  await expect(panel.getByText('Approved', { exact: true })).toBeVisible();
  await expect(panel.getByRole('heading', { name: 'Recorded review' })).toBeVisible();
});
