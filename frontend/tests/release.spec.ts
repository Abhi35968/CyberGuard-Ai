import { expect, test } from '@playwright/test';
import { fileURLToPath } from 'node:url';

test('release journey through the live API and PostgreSQL', async ({ page }) => {
  test.skip(process.env.CG_RELEASE_E2E !== '1', 'Requires the live release API and PostgreSQL');
  test.setTimeout(180_000);
  page.setDefaultTimeout(10_000);
  const fixture = fileURLToPath(new URL('../../fixtures/sboms/order-worker.cdx.json', import.meta.url));
  const application = 'Order worker release ' + Date.now();
  const advisory = 'GHSA-29mw-wpgm-hmr9';

  await page.goto('/');
  await page.getByLabel('Application name').fill(application);
  await page.getByLabel('Environment', { exact: true }).fill('production');
  await page.getByRole('combobox', { name: 'Criticality', exact: true }).selectOption('critical');
  await page.getByLabel('Internet exposed').check();
  await page.getByRole('button', { name: 'Create application' }).click();
  await expect(page.getByLabel('Registered application')).toContainText(application);
  await page.getByLabel('CycloneDX JSON file').setInputFiles(fixture);
  const uploaded = page.waitForResponse((response) => response.url().includes('/scans/upload/') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Upload SBOM' }).click();
  const uploadResponse = await uploaded;
  expect(uploadResponse.status()).toBe(201);
  const upload = await uploadResponse.json();
  expect(upload.summary.total_components).toBe(2);
  expect(upload.summary.total_dependency_edges).toBe(2);
  await expect(page.getByRole('heading', { name: 'Scan inventory' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Dependency relationships' })).toBeVisible();

  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  await expect(page.getByText('Analysis complete', { exact: true })).toBeVisible({ timeout: 135_000 });
  const base = '/api/v1/scans/' + upload.scan_id;
  const analysis = await (await page.request.get(base + '/vulnerability-summary')).json();
  expect(analysis.components_analyzed).toBe(2);
  expect(analysis.source_failures).toEqual({});
  expect(analysis.enrichment_coverage.available).toEqual({
    kev: analysis.enrichment_coverage.cve_count, epss: analysis.enrichment_coverage.cve_count,
    nvd: analysis.enrichment_coverage.cve_count,
  });

  await page.getByRole('button', { name: 'Prioritize findings' }).click();
  await expect(page.getByRole('table', { name: 'Prioritized findings' })).toContainText(advisory);
  await page.getByText('Machine learning insights', { exact: true }).click();
  await expect(page.getByRole('region', { name: 'Machine learning insights' })).toContainText('Live ML unavailable');

  const table = page.getByRole('table').filter({ has: page.getByRole('columnheader', { name: 'Identifiers', exact: true }) });
  const finding = table.getByRole('row').filter({ hasText: advisory });
  await finding.getByRole('button', { name: 'Investigate', exact: true }).click();
  const investigation = page.getByRole('region', { name: 'Agentic investigation' });
  await investigation.getByRole('button', { name: 'Start investigation' }).click();
  await expect(investigation.getByText('Awaiting human review', { exact: true })).toBeVisible();
  await expect(investigation).toContainText('Hosted synthesis · unavailable');
  await expect(investigation.getByText('Evaluate upgrade to 4.17.21 for this advisory')).toBeVisible();
  await investigation.getByText('Asset and dependency investigation', { exact: true }).click();
  await expect(investigation.getByRole('list', { name: 'Shortest observed dependency path' }).first()).toContainText('lodash');
  await investigation.getByText(/^Supporting evidence/).click();
  await investigation.locator('.case-evidence summary').filter({ hasText: 'osv · ' + advisory }).click();
  await expect(investigation.getByRole('link', { name: 'Open source' })).toHaveAttribute('href', 'https://api.osv.dev/v1/vulns/' + advisory);

  await investigation.getByLabel('Reviewer name').fill('Release reviewer');
  await investigation.getByRole('combobox', { name: 'Review decision', exact: true }).selectOption('approve');
  await investigation.getByLabel('Review notes').fill('Approve the proposed validation steps for this disposable release run.');
  await investigation.getByRole('button', { name: 'Record review' }).click();
  await expect(investigation.getByText('Approved', { exact: true })).toBeVisible();
  await investigation.getByRole('button', { name: 'Close investigation' }).click();
  await finding.getByRole('button', { name: 'Investigate', exact: true }).click();
  await expect(investigation.getByLabel('Investigation history')).toBeVisible();
  await expect(investigation.getByRole('heading', { name: 'Recorded review' })).toBeVisible();
  await expect(investigation).toContainText('Release reviewer');
});

test('checks a mixed npm and PyPI SBOM with live OSV', async ({ page }) => {
  test.skip(process.env.CG_RELEASE_E2E !== '1', 'Requires the live release API and PostgreSQL');
  test.setTimeout(160_000);
  page.setDefaultTimeout(10_000);
  const advisory = 'GHSA-q2x7-8rv6-6q7h';
  const api = '/api/v1';
  const fixture = fileURLToPath(new URL('../../fixtures/sboms/mixed-web-worker.cdx.json', import.meta.url));
  await page.goto('/');
  await page.getByLabel('Application name').fill('Mixed worker release ' + Date.now());
  await page.getByRole('button', { name: 'Create application' }).click();
  await expect(page.getByRole('combobox', { name: 'Registered application' })).toContainText('Mixed worker release');
  await page.getByLabel('CycloneDX JSON file').setInputFiles(fixture);
  const upload = page.waitForResponse((response) => response.url().includes('/scans/upload/') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Upload SBOM' }).click();
  const response = await upload;
  expect(response.status()).toBe(201);
  const accepted = await response.json();
  expect(accepted.summary.ecosystem_distribution).toEqual({ npm: 2, pypi: 2 });
  expect(accepted.summary.transitive_dependency_count).toBe(1);
  await page.getByRole('button', { name: 'Analyze vulnerabilities' }).click();
  const scan = api + '/scans/' + accepted.scan_id;
  await expect.poll(async () => {
    const status = await (await page.request.get(scan + '/vulnerability-summary')).json();
    return status.analysis_timestamp;
  }, { timeout: 130_000 }).not.toBeNull();

  const lookup = async (ecosystem: string) => (await (await page.request.get(scan + '/findings?ecosystem=' + ecosystem)).json()).items;
  const npm = await lookup('npm');
  expect(npm.some((item: { package_name: string; package_version: string }) => item.package_name === 'lodash' && item.package_version === '4.17.20')).toBe(true);
  const python = (await lookup('pypi')).find((item: { vulnerability_id: string }) => item.vulnerability_id === advisory);
  expect(python).toMatchObject({ package_ecosystem: 'PyPI', package_name: 'jinja2', package_version: '3.1.4' });
  const detail = await (await page.request.get(api + '/findings/' + python.id)).json();
  expect(detail.purl).toBe('pkg:pypi/jinja2@3.1.4');
  expect(detail.fixed_versions).toContain('3.1.5');
  expect(detail.evidence).toEqual(expect.arrayContaining([
    expect.objectContaining({ source: 'osv', external_id: advisory }),
    expect.objectContaining({ source: 'osv_query', payload: expect.objectContaining({ ecosystem: 'PyPI' }) }),
  ]));
  await page.getByRole('button', { name: 'Prioritize findings' }).click();
  await expect(page.getByRole('table', { name: 'Prioritized findings' })).toContainText(advisory);
  await page.getByRole('combobox', { name: 'Findings ecosystem' }).selectOption('pypi');
  const table = page.getByRole('table').filter({ has: page.getByRole('columnheader', { name: 'Identifiers', exact: true }) });
  await expect(table.getByRole('row').filter({ hasText: 'lodash' })).toHaveCount(0);
  const primaryIdentifier = page.getByRole('cell', { name: new RegExp('^' + advisory + '(,|$)') });
  await table.getByRole('row').filter({ has: primaryIdentifier }).getByRole('button', { name: 'Investigate' }).click();
  const investigation = page.getByRole('region', { name: 'Agentic investigation' });
  await investigation.getByRole('button', { name: 'Start investigation' }).click();
  await expect(investigation.getByText('Awaiting human review', { exact: true })).toBeVisible();
  await expect(investigation.getByText('Evaluate upgrade to 3.1.5 for this advisory')).toBeVisible();
});
