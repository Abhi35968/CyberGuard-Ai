import { expect, test } from '@playwright/test';
import { fileURLToPath } from 'node:url';

const fixture = fileURLToPath(new URL('../../fixtures/sboms/mixed-web-worker-replacement.cdx.json', import.meta.url));

test('uploads a replacement, opens verification, and preserves incomplete and failed history', async ({ page }) => {
  const original = { id: 'original', original_filename: 'mixed-web-worker.cdx.json', status: 'completed', created_at: '2026-11-25T00:00:00Z' };
  const replacement = { ...original, id: 'replacement', original_filename: 'mixed-web-worker-replacement.cdx.json', created_at: '2026-11-26T00:00:00Z' };
  const risk = { findings: 3, assessed: 3, priorities: { medium: 3 }, highest_score: 55, mean_score: 50 };
  const summary = {
    components: { upgraded: 2 }, dependencies: { added: 1 }, findings: { cleared: 1, remaining: 1, introduced: 1 },
    replacement_components_checked: 4, unverified_packages: 0, warnings: [], source_failures: {},
    original_risk: risk, replacement_risk: risk, risk_comparable: true, graph_complete: true,
  };
  const base = {
    id: 'report', original_scan_id: 'original', replacement_scan_id: 'replacement', created_at: replacement.created_at,
    policy_version: 'cg-risk-1.0', status: 'completed', summary, error: null,
  };
  const partial = { ...base, id: 'partial', status: 'partial', summary: { ...summary, warnings: ['Replacement intelligence is incomplete.'] } };
  const failed = { ...base, id: 'failed', status: 'failed', summary: null, error: 'The comparison could not finish.' };
  const component = { name: 'jinja2', ecosystem: 'PyPI', version: '3.1.4', purl: 'pkg:pypi/jinja2@3.1.4' };
  const advisory = {
    advisory_id: 'GHSA-q2x7-8rv6-6q7h', original_component: component, replacement_component: { ...component, version: '3.1.5' },
    original: { affected_status: 'affected', fixed_versions: ['3.1.5'], affected_ranges: [], cvss: 5.4, kev: false, epss: 0.05, risk_score: 50, risk_priority: 'medium', path: null },
    replacement: { affected_status: 'not_affected', fixed_versions: [], affected_ranges: [], cvss: null, kev: null, epss: null, risk_score: null, risk_priority: null, path: null },
    explanation: 'The exact-version lookup corroborates the documented fix boundary.', fixed_boundary: '3.1.5',
    compatibility: { status: 'NO_METADATA', detail: 'No reliable declared constraint was supplied.', constraints: [], build_test_status: 'NOT_RUN' },
    evidence: [{ id: 'evidence', source: 'osv', external_id: 'GHSA-q2x7-8rv6-6q7h', url: 'https://osv.dev/vulnerability/GHSA-q2x7-8rv6-6q7h', retrieved_at: replacement.created_at }],
  };
  const collection = <T,>(items: T[]) => ({ items, total: items.length, limit: 20, offset: 0 });
  let uploaded = false;
  let submitted = false;
  await page.route('**/api/v1/**', async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path.endsWith('/applications')) return route.fulfill({ json: [{ id: 'demo', name: 'Mixed worker', criticality: 'high', environment: 'production', internet_exposed: true }] });
    if (path.endsWith('/applications/demo/scans')) return route.fulfill({ json: collection(uploaded ? [replacement, original] : [original]) });
    if (path.endsWith('/scans/upload/demo')) {
      uploaded = true;
      return route.fulfill({ status: 201, json: { scan_id: 'replacement', status: 'completed' } });
    }
    if (path.endsWith('/applications/demo/comparisons') && route.request().method() === 'POST') {
      expect(route.request().postDataJSON()).toEqual({ original_scan_id: 'original', replacement_scan_id: 'replacement' });
      submitted = true;
      return route.fulfill({ status: 202, json: { ...base, status: 'pending', summary: null } });
    }
    if (path.endsWith('/applications/demo/comparisons')) return route.fulfill({ json: collection(submitted ? [base, partial, failed] : [partial, failed]) });
    if (path.endsWith('/comparisons/report') || path.endsWith('/comparisons/failed/retry')) return route.fulfill({ json: base });
    if (path.endsWith('/verification')) {
      const classes = path.includes('/partial/') ? ['uncertain'] : ['cleared', 'remaining', 'introduced'];
      const classification = url.searchParams.get('classification');
      const outcomes: Record<string, string> = { cleared: 'VERIFIED_CLEARED', remaining: 'REMAINS_VULNERABLE', introduced: 'REMAINS_VULNERABLE', uncertain: 'FIX_VERSION_SATISFIED' };
      return route.fulfill({ json: collection(classes.filter((key) => !classification || key === classification)
        .map((key) => ({ ...advisory, classification: key, outcome: outcomes[key] }))) });
    }
    if (path.endsWith('/components')) {
      return route.fulfill({ json: collection([{ change: 'upgraded', original: component, replacement: advisory.replacement_component, compatibility: advisory.compatibility }]) });
    }
    throw new Error('Unexpected comparison request ' + path);
  });
  await page.goto('/');
  await page.getByText('SBOM Comparison & Remediation Verification', { exact: true }).click();
  const panel = page.getByRole('region', { name: 'SBOM comparison controls' });
  await panel.getByRole('combobox', { name: 'Original completed scan' }).selectOption('original');
  await panel.getByLabel('Replacement SBOM file').setInputFiles(fixture);
  await panel.getByRole('button', { name: 'Upload replacement SBOM' }).click();
  await expect(panel.getByRole('combobox', { name: 'Replacement completed scan' })).toHaveValue('replacement');
  await panel.getByRole('button', { name: 'Start comparison' }).click();
  await expect(panel.getByText('Comparison complete', { exact: true })).toBeVisible();
  await expect(panel.getByText('2 upgraded packages · 1 findings cleared · 1 remaining · 1 introduced')).toBeVisible();
  await panel.getByRole('combobox', { name: 'Finding classification' }).selectOption('cleared');
  await panel.getByText(/^Cleared · jinja2/).click();
  await expect(panel.getByText('Verified cleared', { exact: true })).toBeVisible();
  await expect(panel.getByText('Build and tests · NOT_RUN')).toBeVisible();
  await panel.getByText(/^Supporting sources/).click();
  await expect(panel.getByRole('link', { name: /GHSA-q2x7/ })).toBeVisible();
  await panel.getByRole('combobox', { name: 'Finding classification' }).selectOption('remaining');
  await expect(panel.getByText(/^Remaining · jinja2/)).toBeVisible();
  await panel.getByRole('combobox', { name: 'Finding classification' }).selectOption('introduced');
  await expect(panel.getByText(/^Newly introduced · jinja2/)).toBeVisible();
  await panel.getByRole('combobox', { name: 'Comparison details' }).selectOption('component');
  await expect(panel.getByText(/^upgraded · jinja2/)).toBeVisible();
  await panel.getByRole('combobox', { name: 'Comparison history' }).selectOption('partial');
  await expect(panel.getByText('Incomplete comparison', { exact: true })).toBeVisible();
  await expect(panel.getByText(/upgraded packages ·/)).toHaveCount(0);
  await panel.getByRole('combobox', { name: 'Finding classification' }).selectOption('uncertain');
  await panel.getByText(/^Uncertain · jinja2/).click();
  await expect(panel.getByText('Fixed-version boundary satisfied', { exact: true })).toBeVisible();
  await panel.getByRole('combobox', { name: 'Comparison history' }).selectOption('failed');
  await expect(panel.getByText('Comparison failed', { exact: true })).toBeVisible();
  await panel.getByRole('button', { name: 'Retry comparison' }).click();
  await expect(panel.getByText('Comparison complete', { exact: true })).toBeVisible();
});
