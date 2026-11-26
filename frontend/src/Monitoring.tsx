import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import {
  acknowledgeMonitoringAlert, errorMessage, getMonitoring, getMonitoringAlerts, getMonitoringRuns,
  requestMonitoringRun, saveMonitoring,
} from './api';
import type { Page } from './api';
import type { MonitoringAlert, MonitoringRun, MonitoringSettings, MonitoringStatus } from './monitoring-types';

const statusLabels: Record<MonitoringStatus, string> = {
  pending: 'Pending', running: 'Running', completed: 'Completed', partial: 'Partial coverage', failed: 'Failed',
};

const eventLabels: Record<string, string> = {
  NEW_VULNERABILITY: 'New vulnerability match',
  KEV_ADDED: 'Added to CISA KEV',
  FIX_AVAILABLE: 'Advisory fix available',
  SEVERITY_CHANGED: 'Severity changed',
  RISK_CHANGED: 'Organizational risk changed',
  ADVISORY_NO_LONGER_MATCHED: 'Advisory no longer matched',
};

function dateText(value: string | null) {
  return value ? new Date(value).toLocaleString() : 'Unavailable';
}

function sourceLink(value: string) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

function Pager({ page, onChange, label }: { page: Page<unknown>; onChange: (offset: number) => void; label: string }) {
  if (page.total <= page.limit) return null;
  return <div className="pagination">
    <button type="button" className="secondary" disabled={page.offset === 0} onClick={() => onChange(page.offset - page.limit)}>Newer {label}</button>
    <button type="button" className="secondary" disabled={page.offset + page.limit >= page.total} onClick={() => onChange(page.offset + page.limit)}>Older {label}</button>
  </div>;
}

function RunDetails({ run }: { run: MonitoringRun }) {
  return <details className="case-specialist">
    <summary>{statusLabels[run.status]} · {dateText(run.created_at)} · {run.changes_detected} changes</summary>
    <p>SBOM scan · {run.scan_id ?? 'Selected when the worker starts'}</p>
    {run.baseline_run_id && <p>Compared with run · {run.baseline_run_id}</p>}
    <p>{run.components_checked} components checked · {run.components_skipped} skipped · {run.findings_observed} findings observed</p>
    <p>{run.successful_lookups} successful lookups · {run.failed_lookups} unavailable</p>
    {run.error && <p className="error">{run.error}</p>}
    {run.warnings.map((warning) => <p className="muted" key={warning}>{warning}</p>)}
    {Object.entries(run.source_failures).map(([source, failures]) =>
      <p className="error" key={source}>{source.toUpperCase()} · {failures.join(' ')}</p>
    )}
  </details>;
}

function AlertCard({ alert, busy, onAcknowledge }: { alert: MonitoringAlert; busy: boolean; onAcknowledge: () => void }) {
  return <details className="case-specialist">
    <summary>{eventLabels[alert.event_type] ?? alert.event_type} · {alert.package_name}@{alert.installed_version} · {alert.acknowledged_at ? 'Acknowledged' : alert.priority}</summary>
    <p>{alert.ecosystem === 'pypi' ? 'PyPI' : alert.ecosystem} · {alert.advisory_id} · {dateText(alert.created_at)}</p>
    <p>{alert.explanation}</p>
    <p>{alert.recommended_action}</p>
    <div className="monitoring-values">
      <div><strong>Previous value</strong><pre>{JSON.stringify(alert.previous_value, null, 2)}</pre></div>
      <div><strong>Current value</strong><pre>{JSON.stringify(alert.current_value, null, 2)}</pre></div>
    </div>
    <details>
      <summary>Source evidence ({alert.evidence.length})</summary>
      <ul>{alert.evidence.map((item) => {
        const url = sourceLink(item.url);
        return <li key={item.id}>{url
          ? <a href={url} target="_blank" rel="noreferrer">{item.source.toUpperCase()} · {item.external_id}</a>
          : <span>{item.source.toUpperCase()} · {item.external_id}</span>}
          <small> · Retrieved {dateText(item.retrieved_at)}</small></li>;
      })}</ul>
    </details>
    {alert.acknowledged_at
      ? <p>Acknowledged {dateText(alert.acknowledged_at)}</p>
      : <button type="button" className="secondary" disabled={busy} onClick={onAcknowledge}>Acknowledge alert</button>}
  </details>;
}

function MonitoringPanel({ applicationId, inventoryRevision }: { applicationId: string; inventoryRevision?: string }) {
  const [settings, setSettings] = useState<MonitoringSettings | null>(null);
  const [runs, setRuns] = useState<Page<MonitoringRun> | null>(null);
  const [alerts, setAlerts] = useState<Page<MonitoringAlert> | null>(null);
  const [runOffset, setRunOffset] = useState(0);
  const [alertOffset, setAlertOffset] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let failures = 0;
    async function poll() {
      try {
        const [state, history, events] = await Promise.all([
          getMonitoring(applicationId, controller.signal),
          getMonitoringRuns(applicationId, runOffset, controller.signal),
          getMonitoringAlerts(applicationId, alertOffset, controller.signal),
        ]);
        if (controller.signal.aborted) return;
        setSettings(state);
        setRuns(history);
        setAlerts(events);
        setLoadError('');
        failures = 0;
        timer = window.setTimeout(poll, 5000);
      } catch (error) {
        if (controller.signal.aborted) return;
        setLoadError(errorMessage(error));
        if (++failures < 3) timer = window.setTimeout(poll, 5000);
      }
    }
    if (!busy) void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [applicationId, inventoryRevision, runOffset, alertOffset, refresh, busy]);

  async function update(action: () => Promise<unknown>) {
    setBusy(true);
    setActionError('');
    try {
      await action();
      setRefresh((value) => value + 1);
    } catch (error) {
      setActionError(errorMessage(error));
    } finally {
      setBusy(false);
    }
  }

  function configure(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    void update(async () => setSettings(await saveMonitoring(applicationId, {
      enabled: data.has('enabled'), interval_minutes: Number(data.get('interval')),
      risk_threshold: Number(data.get('risk')),
    })));
  }

  const pending = settings?.latest_status === 'pending' || settings?.latest_status === 'running';
  return <section aria-label="Monitoring controls">
    <p className="muted">Checks the latest uploaded SBOM for changes in vulnerability intelligence. This check cannot verify remediation. Acknowledging an alert records that it was seen.</p>
    {loadError && <p role="alert" className="error">{loadError} <button type="button" className="secondary" onClick={() => setRefresh((value) => value + 1)}>Refresh monitoring</button></p>}
    {actionError && <p role="alert" className="error">{actionError}</p>}
    {!settings && !loadError && <p role="status">Loading monitoring…</p>}
    {settings && <>
      {!settings.eligible && <p>Upload an SBOM to enable monitoring.</p>}
      <form onSubmit={configure} key={[settings.enabled, settings.interval_minutes, settings.risk_threshold].join('/')}>
        <fieldset disabled={busy}>
          <label className="checkbox"><input type="checkbox" name="enabled" defaultChecked={settings.enabled} disabled={!settings.eligible} /> Enable monitoring</label>
          <div className="form-row">
            <label>Interval (minutes)<input name="interval" type="number" min={15} max={10080} defaultValue={settings.interval_minutes} required /></label>
            <label>Risk change threshold (points)<input name="risk" type="number" min={1} max={30} defaultValue={settings.risk_threshold} required /></label>
          </div>
          <button type="submit" className="secondary">Save monitoring settings</button>
        </fieldset>
      </form>
      <div className="analysis-heading">
        <p role="status">{settings.latest_status ? statusLabels[settings.latest_status] : 'No monitoring runs yet'}</p>
        <button type="button" disabled={busy || !settings.enabled || !settings.eligible || pending}
          onClick={() => void update(async () => {
            const latest = await requestMonitoringRun(applicationId);
            setSettings((current) => current && { ...current, latest_status: latest.status, latest_run: latest });
            setRunOffset(0);
          })}>Run monitoring now</button>
      </div>
      {settings.latest_status === 'pending' && <p className="muted">Waiting for the monitoring worker.</p>}
      <dl className="metrics">
        <div><dt>Last successful check</dt><dd>{dateText(settings.last_successful_at)}</dd></div>
        <div><dt>Next scheduled check</dt><dd>{settings.enabled ? dateText(settings.next_at) : 'Disabled'}</dd></div>
      </dl>
    </>}
    {runs && <>
      <h3>Monitoring history</h3>
      {runs.total === 0 && <p>No runs have been recorded.</p>}
      {runs.items.map((run) => <RunDetails key={run.id} run={run} />)}
      <Pager page={runs} onChange={setRunOffset} label="runs" />
    </>}
    {alerts && <>
      <h3>Monitoring alerts</h3>
      {alerts.total === 0 && <p>No confirmed changes have been reported.</p>}
      {alerts.items.map((alert) => <AlertCard key={alert.id} alert={alert} busy={busy} onAcknowledge={() => void update(async () => {
        const acknowledged = await acknowledgeMonitoringAlert(alert.id);
        setAlerts((current) => current && { ...current, items: current.items.map((item) => item.id === alert.id ? acknowledged : item) });
      })} />)}
      <Pager page={alerts} onChange={setAlertOffset} label="alerts" />
    </>}
  </section>;
}

export function Monitoring({ applicationId, inventoryRevision }: { applicationId: string; inventoryRevision?: string }) {
  const [open, setOpen] = useState(false);
  return <details className="card monitoring-card" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Continuous Monitoring</summary>
    {open && <MonitoringPanel applicationId={applicationId} inventoryRevision={inventoryRevision} />}
  </details>;
}
