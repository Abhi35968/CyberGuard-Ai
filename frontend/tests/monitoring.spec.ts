import { expect, test } from '@playwright/test';

test('configures monitoring, shows incomplete and failed runs, and acknowledges a change', async ({ page }) => {
  const time = '2026-11-26T07:00:00Z';
  const application = { id: 'app', name: 'Mixed worker', criticality: 'high', environment: 'production', internet_exposed: true };
  const baseRun = {
    id: 'baseline', scan_id: 'scan', baseline_run_id: null, status: 'completed', created_at: time,
    started_at: time, completed_at: time, assessment_complete: true, components_checked: 4, components_skipped: 0,
    findings_observed: 2, changes_detected: 0, successful_lookups: 7, failed_lookups: 0, error: null,
    source_failures: {}, warnings: ['First complete baseline.'],
  };
  const alert = {
    id: 'alert', event_type: 'FIX_AVAILABLE', run_id: 'changed', advisory_id: 'GHSA-q2x7-8rv6-6q7h',
    package_name: 'jinja2', ecosystem: 'pypi', installed_version: '3.1.4', priority: 'medium',
    previous_value: [], current_value: ['3.1.5'], created_at: time, acknowledged_at: null as string | null,
    explanation: 'The advisory lists an additional fixed version. The installed version is unchanged.',
    recommended_action: 'Review project constraints.',
    evidence: [{ id: 'source', source: 'osv', external_id: 'GHSA-q2x7-8rv6-6q7h', url: 'https://osv.dev/vulnerability/GHSA-q2x7-8rv6-6q7h', retrieved_at: time }],
  };
  let config = { enabled: false, interval_minutes: 1440, risk_threshold: 5 };
  let queued = false;
  let completed = false;
  const result = <T,>(items: T[]) => ({ items, total: items.length, limit: 10, offset: 0 });
  const state = () => ({
    ...config, eligible: true,
    latest_status: completed ? 'partial' : queued ? 'pending' : null,
    latest_run: null, last_successful_at: completed ? time : null, next_at: config.enabled ? time : null,
  });
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/applications')) return route.fulfill({ json: [application] });
    if (path.endsWith('/applications/app/scans')) return route.fulfill({ json: result([]) });
    if (path.endsWith('/monitoring')) {
      if (route.request().method() === 'PUT') config = route.request().postDataJSON();
      return route.fulfill({ json: state() });
    }
    if (path.endsWith('/monitoring/run')) {
      queued = true;
      return route.fulfill({ status: 202, json: { ...baseRun, id: 'queued', status: 'pending' } });
    }
    if (path.endsWith('/monitoring/runs')) return route.fulfill({ json: result(completed ? [
      { ...baseRun, id: 'partial', status: 'partial', assessment_complete: false,
        failed_lookups: 1, source_failures: { kev: ['HTTP 503.'] } },
      { ...baseRun, id: 'failed', status: 'failed', assessment_complete: false, error: 'The worker lease expired.' },
      baseRun,
    ] : []) });
    if (path.endsWith('/monitoring/alerts')) return route.fulfill({ json: result(completed ? [alert] : []) });
    if (path.endsWith('/monitoring/alerts/alert/acknowledge')) {
      alert.acknowledged_at = time;
      return route.fulfill({ json: alert });
    }
    throw new Error('Unexpected browser request ' + path);
  });

  await page.goto('/');
  await page.getByText('Continuous Monitoring', { exact: true }).click();
  const controls = page.getByRole('region', { name: 'Monitoring controls' });
  await expect(controls.getByRole('button', { name: 'Run monitoring now' })).toBeDisabled();
  await controls.getByRole('checkbox', { name: 'Enable monitoring' }).check();
  await controls.getByLabel('Interval (minutes)').fill('60');
  await controls.getByRole('button', { name: 'Save monitoring settings' }).click();
  await expect(controls.getByRole('button', { name: 'Run monitoring now' })).toBeEnabled();
  expect(config).toEqual({ enabled: true, interval_minutes: 60, risk_threshold: 5 });
  await controls.getByRole('button', { name: 'Run monitoring now' }).click();
  await expect(controls.getByText('Waiting for the monitoring worker.')).toBeVisible();
  completed = true;
  await expect(controls.getByRole('status')).toHaveText('Partial coverage', { timeout: 8000 });
  await controls.getByText(/^Partial coverage ·/).click();
  await expect(controls.getByText('KEV · HTTP 503.')).toBeVisible();
  await controls.getByText(/^Failed ·/).click();
  await expect(controls.getByText('The worker lease expired.')).toBeVisible();
  await controls.getByText(/^Advisory fix available ·/).click();
  await expect(controls.getByText('Previous value')).toBeVisible();
  await expect(controls.getByText('Current value')).toBeVisible();
  await expect(controls.getByText(/3\.1\.5/)).toBeVisible();
  await controls.getByText(/^Source evidence/).click();
  await expect(controls.getByRole('link', { name: 'OSV · GHSA-q2x7-8rv6-6q7h' })).toBeVisible();
  await controls.getByRole('button', { name: 'Acknowledge alert' }).click();
  await expect(controls.getByText(/^Acknowledged /)).toBeVisible();
  await controls.getByRole('checkbox', { name: 'Enable monitoring' }).uncheck();
  await controls.getByRole('button', { name: 'Save monitoring settings' }).click();
  await expect(controls.getByRole('button', { name: 'Run monitoring now' })).toBeDisabled();
  expect(config.enabled).toBe(false);
});
