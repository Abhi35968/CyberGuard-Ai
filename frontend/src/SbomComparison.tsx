import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { errorMessage, listScans, request, uploadSbom } from './api';
import type { Page, ScanEntry } from './api';

interface RiskTotals {
  findings: number;
  assessed: number;
  priorities: Record<string, number>;
  highest_score: number | null;
  mean_score: number | null;
}

interface Report {
  id: string;
  original_scan_id: string;
  replacement_scan_id: string;
  status: 'pending' | 'running' | 'completed' | 'partial' | 'failed';
  created_at: string;
  error: string | null;
  policy_version: string;
  summary: {
    components: Record<string, number>;
    dependencies: Record<string, number>;
    findings: Record<string, number>;
    warnings: string[];
    source_failures: Record<string, string[]>;
    replacement_components_checked: number;
    unverified_packages: number;
    original_analysis_status: string;
    graph_complete: boolean;
    original_risk: RiskTotals;
    replacement_risk: RiskTotals;
    risk_comparable: boolean;
  } | null;
}

interface PackageState {
  name: string;
  ecosystem: string | null;
  version: string | null;
  purl: string | null;
}

interface Compatibility {
  status: string;
  detail: string;
  constraints: string[];
  build_test_status: 'NOT_RUN';
}

interface ComponentResult {
  change: string;
  original: PackageState | null;
  replacement: PackageState | null;
  explanation: string;
  compatibility: Compatibility;
  replacement_lookup: string | null;
}

interface DependencyResult {
  change: string;
  component: string;
  dependency: string;
  previous_relationship: string | null;
  current_relationship: string | null;
}

interface FindingState {
  affected_status: string;
  fixed_versions: string[];
  affected_ranges: Record<string, unknown>[];
  cvss: number | null;
  kev: boolean | null;
  epss: number | null;
  risk_score: number | null;
  risk_priority: string | null;
  path: { shortest_path: { name: string }[] } | null;
}

interface FindingResult {
  advisory_id: string;
  classification: string;
  outcome: string;
  original_component: PackageState | null;
  replacement_component: PackageState | null;
  original: FindingState | null;
  replacement: FindingState | null;
  fixed_boundary: string | null;
  reason_code: string;
  explanation: string;
  compatibility: Compatibility;
  evidence: { id: string; source: string; external_id: string; url: string; retrieved_at: string }[];
}

const statuses: Record<Report['status'], string> = {
  pending: 'Pending', running: 'Running comparison', completed: 'Comparison complete',
  partial: 'Incomplete comparison', failed: 'Comparison failed',
};
const findingsLabels: Record<string, string> = {
  '': 'All findings', cleared: 'Cleared', remaining: 'Remaining', introduced: 'Newly introduced', uncertain: 'Uncertain',
};
const outcomeLabels: Record<string, string> = {
  VERIFIED_CLEARED: 'Verified cleared', REMAINS_VULNERABLE: 'Remains vulnerable',
  FIX_VERSION_SATISFIED: 'Fixed-version boundary satisfied',
  FIX_AVAILABLE_NOT_APPLIED: 'Fix available, still affected', UNCERTAIN: 'Uncertain',
  NOT_APPLICABLE: 'Component absent from the replacement SBOM',
};

function label(value: string) { return value.replaceAll('_', ' '); }
function version(value: PackageState | null) { return value?.version ?? 'Unavailable'; }
function sourceLink(value: string) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

function Note({ data }: { data: Compatibility }) {
  return <p>{data.detail} {data.constraints.length > 0 && <>Declared constraints · <code>{data.constraints.join(' · ')}</code>. </>}<strong>Build and tests · {data.build_test_status}</strong></p>;
}

function AdvisoryState({ title, state }: { title: string; state: FindingState | null }) {
  const path = state?.path?.shortest_path.map((node) => node.name).join(' → ');
  return <div>
    <strong>{title}</strong>
    <p>{state ? label(state.affected_status) : 'No corresponding observation'}</p>
    {state && <>
      <p>Advisory fix · {state.fixed_versions.join(', ') || 'Unavailable'}</p>
      <p>CVSS · {state.cvss ?? 'Unavailable'} · KEV · {state.kev === null ? 'Unavailable' : state.kev ? 'Listed' : 'Absent'}</p>
      <p>EPSS · {state.epss === null ? 'Unavailable' : (state.epss * 100).toFixed(2) + '%'} · Risk · {state.risk_score === null ? 'Unavailable' : state.risk_score + '/100 · ' + state.risk_priority}</p>
      {path && <p>Declared path · {path}</p>}
      {state.affected_ranges.length > 0 && <details><summary>Affected ranges</summary><pre>{JSON.stringify(state.affected_ranges, null, 2)}</pre></details>}
    </>}
  </div>;
}

function FindingCard({ finding }: { finding: FindingResult }) {
  const subject = finding.replacement_component ?? finding.original_component;
  return <details className="case-specialist">
    <summary>{findingsLabels[finding.classification]} · {subject?.name} ({subject?.ecosystem ?? 'Unknown ecosystem'}) · {finding.advisory_id}</summary>
    <p>{version(finding.original_component)} → {version(finding.replacement_component)}</p>
    <p><strong>{outcomeLabels[finding.outcome]}</strong> · {finding.explanation}</p>
    {finding.fixed_boundary && <p>Documented fixed-version boundary · <code>{finding.fixed_boundary}</code></p>}
    <Note data={finding.compatibility} />
    <div className="monitoring-values"><AdvisoryState title="Original evidence" state={finding.original} /><AdvisoryState title="Replacement evidence" state={finding.replacement} /></div>
    <details><summary>Supporting sources ({finding.evidence.length})</summary><ul>{finding.evidence.map((row) => {
      const href = row.source === 'osv_query' ? undefined : sourceLink(row.url);
      return <li key={row.id}>{href ? <a href={href} target="_blank" rel="noreferrer">{row.source} · {row.external_id}</a> : <span>{row.source} · {row.external_id}</span>} · {new Date(row.retrieved_at).toLocaleString()}</li>;
    })}</ul></details>
  </details>;
}

function PageControls({ page, change }: { page: Page<unknown>; change: (offset: number) => void }) {
  if (page.total <= page.limit) return null;
  return <div className="pagination">
    <button type="button" className="secondary" disabled={!page.offset} onClick={() => change(page.offset - page.limit)}>Previous page</button>
    <span>{page.offset + 1}–{page.offset + page.items.length} of {page.total}</span>
    <button type="button" className="secondary" disabled={page.offset + page.limit >= page.total} onClick={() => change(page.offset + page.limit)}>Next page</button>
  </div>;
}

function ReportItems({ report }: { report: Report }) {
  const [section, setSection] = useState('findings');
  const [filter, setFilter] = useState('');
  const [page, setPage] = useState<Page<FindingResult | ComponentResult | DependencyResult> | null>(null);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    const path = section === 'findings' ? '/verification?classification=' + filter : '/components?kind=' + section;
    const query = section === 'findings' && !filter ? '/verification?limit=20' : path + '&limit=20';
    setError('');
    setPage(null);
    request<Page<FindingResult | ComponentResult | DependencyResult>>('/comparisons/' + report.id + query + '&offset=' + offset, {
      signal: controller.signal,
    }).then((value) => { if (!controller.signal.aborted) setPage(value); }).catch((cause) => {
      if (!controller.signal.aborted) setError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [report.id, section, filter, offset]);
  return <>
    <div className="form-row">
      <label>Comparison details<select value={section} onChange={(event) => { setSection(event.target.value); setOffset(0); }}>
        <option value="findings">Vulnerabilities and verification</option>
        <option value="component">Component changes</option>
        <option value="dependency">Dependency changes</option>
      </select></label>
      {section === 'findings' && <label>Finding classification<select value={filter} onChange={(event) => { setFilter(event.target.value); setOffset(0); }}>
        {Object.entries(findingsLabels).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
      </select></label>}
    </div>
    {error && <p role="alert" className="error">{error}</p>}
    {!page && !error && <p role="status">Loading comparison details…</p>}
    {page && page.items.length === 0 && <p>{section === 'dependency' && !report.summary?.graph_complete ? 'Graph coverage is insufficient to compare dependency changes.' : 'No matching comparison entries.'}</p>}
    {page?.items.map((item, index) => {
      const key = `${section}-${page.offset + index}`;
      if ('classification' in item) return <FindingCard key={key} finding={item} />;
      if ('dependency' in item) return <p key={key}>{label(item.change)} · {item.component} → {item.dependency}{item.current_relationship && <> · {item.previous_relationship} → {item.current_relationship}</>}</p>;
      const subject = item.replacement ?? item.original;
      return <details key={key} className="case-specialist">
        <summary>{label(item.change)} · {subject?.name} ({subject?.ecosystem ?? 'Unknown ecosystem'}) · {version(item.original)} → {version(item.replacement)}</summary>
        {item.original?.purl && <p>Original PURL · <code>{item.original.purl}</code></p>}
        {item.replacement?.purl && <p>Replacement PURL · <code>{item.replacement.purl}</code></p>}
        {item.replacement_lookup && <p>Replacement lookup · {label(item.replacement_lookup)}</p>}
        {item.explanation && <p>{item.explanation}</p>}
        <Note data={item.compatibility} />
      </details>;
    })}
    {page && <PageControls page={page} change={setOffset} />}
  </>;
}

function RiskSummary({ title, risk }: { title: string; risk: RiskTotals }) {
  return <div><strong>{title}</strong>
    <p>{risk.findings} findings · {risk.assessed} assessed</p>
    <p>{Object.entries(risk.priorities).map(([priority, count]) => priority + ' ' + count).join(' · ')}</p>
    <p>Highest · {risk.highest_score ?? 'Unavailable'} · Mean · {risk.mean_score ?? 'Unavailable'}</p>
  </div>;
}

function ComparisonPanel({ applicationId, onUploaded }: { applicationId: string; onUploaded: () => void }) {
  const path = '/applications/' + applicationId + '/comparisons';
  const [scans, setScans] = useState<ScanEntry[]>([]);
  const [nextScanOffset, setNextScanOffset] = useState<number | null>(null);
  const [scanOffset, setScanOffset] = useState(0);
  const [original, setOriginal] = useState('');
  const [replacement, setReplacement] = useState('');
  const [report, setReport] = useState<Report | null>(null);
  const [history, setHistory] = useState<Page<Report> | null>(null);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [pollError, setPollError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    listScans(applicationId, scanOffset, controller.signal).then((page) => {
      if (controller.signal.aborted) return;
      setScans((previous) => [...new Map([...(scanOffset ? previous : []), ...page.items]
        .filter((item) => item.status === 'completed').map((item) => [item.id, item])).values()]);
      setNextScanOffset(page.offset + page.limit < page.total ? page.offset + page.limit : null);
    }).catch((cause) => { if (!controller.signal.aborted) setError(errorMessage(cause)); });
    return () => controller.abort();
  }, [applicationId, scanOffset]);

  const reportId = report?.id;
  const active = report?.status === 'pending' || report?.status === 'running';
  useEffect(() => {
    const controller = new AbortController();
    request<Page<Report>>(path + '?offset=' + historyOffset, { signal: controller.signal }).then((page) => {
      if (!controller.signal.aborted) setHistory(page);
    }).catch((cause) => { if (!controller.signal.aborted) setError(errorMessage(cause)); });
    return () => controller.abort();
  }, [path, historyOffset, refresh, report?.status]);

  useEffect(() => {
    if (!reportId || !active) return;
    const controller = new AbortController();
    let timer: number | undefined;
    let failures = 0;
    async function poll() {
      try {
        const current = await request<Report>('/comparisons/' + reportId, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setReport(current);
        setPollError('');
        failures = 0;
        if (current.status === 'pending' || current.status === 'running') timer = window.setTimeout(poll, 2000);
      } catch (cause) {
        if (controller.signal.aborted) return;
        setPollError(errorMessage(cause));
        if (++failures < 3) timer = window.setTimeout(poll, 3000);
      }
    }
    void poll();
    return () => { controller.abort(); window.clearTimeout(timer); };
  }, [reportId, active, refresh]);

  async function action(operation: () => Promise<void>) {
    setBusy(true);
    setError('');
    setPollError('');
    try { await operation(); } catch (cause) { setError(errorMessage(cause)); } finally { setBusy(false); }
  }

  function uploadReplacement(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const file = new FormData(form).get('replacement-file');
    if (!(file instanceof File) || !file.size) return;
    void action(async () => {
      const stored = await uploadSbom(applicationId, file);
      setScans((previous) => [{ id: stored.scan_id, status: stored.status, original_filename: file.name, created_at: new Date().toISOString() }, ...previous]);
      setReplacement(stored.scan_id);
      setNextScanOffset((offset) => offset === null ? null : offset + 1);
      form.reset();
      onUploaded();
    });
  }

  function startComparison() {
    void action(async () => setReport(await request<Report>(path, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ original_scan_id: original, replacement_scan_id: replacement }),
    })));
  }

  const options = scans.map((scan) => <option key={scan.id} value={scan.id}>{scan.original_filename} · {new Date(scan.created_at).toLocaleString()} · {scan.id.slice(0, 8)}</option>);
  const summary = report?.summary;
  return <section aria-label="SBOM comparison controls">
    <p className="muted">Select an original scan you have analyzed, then upload or select its replacement. The report verifies observed SBOM changes and advisory evidence.</p>
    {error && <p role="alert" className="error">{error}</p>}
    <div className="form-row">
      <label>Original completed scan<select value={original} disabled={busy} onChange={(event) => setOriginal(event.target.value)}><option value="">Choose the original</option>{options}</select></label>
      <label>Replacement completed scan<select value={replacement} disabled={busy} onChange={(event) => setReplacement(event.target.value)}><option value="">Choose the replacement</option>{options}</select></label>
    </div>
    {nextScanOffset !== null && <button type="button" className="secondary" onClick={() => setScanOffset(nextScanOffset)}>Load older scans</button>}
    <form onSubmit={uploadReplacement}>
      <label>Replacement SBOM file<input type="file" name="replacement-file" accept=".json,application/json" required disabled={busy || !original} /></label>
      <button type="submit" className="secondary" disabled={busy || !original}>Upload replacement SBOM</button>
    </form>
    <button type="button" disabled={busy || active || !original || !replacement || original === replacement} onClick={startComparison}>Start comparison</button>
    {history && <div className="case-history">
      <label>Comparison history<select value={history.items.some((item) => item.id === report?.id) ? report?.id : ''}
        onChange={(event) => {
          const chosen = history.items.find((item) => item.id === event.target.value);
          setPollError('');
          setReport(chosen ?? null);
        }}>
        <option value="">Choose a comparison</option>
        {history.items.map((item) => <option key={item.id} value={item.id}>{statuses[item.status]} · {new Date(item.created_at).toLocaleString()} · {item.id.slice(0, 8)}</option>)}
      </select></label>
      <PageControls page={history} change={setHistoryOffset} />
    </div>}
    {pollError && <p className="error" role="alert">{pollError} <button type="button" className="secondary" onClick={() => setRefresh((value) => value + 1)}>Refresh status</button></p>}
    {report && <>
      <p role="status">{statuses[report.status]}</p>
      {report.error && <p className="error">{report.error}</p>}
      {['partial', 'failed'].includes(report.status) && <button type="button" className="secondary" disabled={busy}
        onClick={() => void action(async () => setReport(await request<Report>('/comparisons/' + report.id + '/retry', { method: 'POST' })))}>Retry comparison</button>}
      {summary && <>
        {report.status === 'completed' && <p>{summary.components.upgraded ?? 0} upgraded packages · {summary.findings.cleared ?? 0} findings cleared · {summary.findings.remaining ?? 0} remaining · {summary.findings.introduced ?? 0} introduced</p>}
        <p>Replacement components checked · {summary.replacement_components_checked} · Unverified · {summary.unverified_packages}</p>
        {summary.warnings.map((warning) => <p key={warning} className="muted">{warning}</p>)}
        {Object.entries(summary.source_failures).map(([source, failures]) => <p key={source} className="error">{source} · {failures.join(' ')}</p>)}
        <h3>Risk comparison · {report.policy_version}</h3>
        <p className="muted">{summary.risk_comparable ? 'Highest and mean scores describe the findings observed in each scan.' : 'Coverage or historical risk scores are incomplete. Treat these values as observations only.'}</p>
        <div className="monitoring-values"><RiskSummary title="Original" risk={summary.original_risk} /><RiskSummary title="Replacement" risk={summary.replacement_risk} /></div>
        <ReportItems key={report.id} report={report} />
      </>}
    </>}
  </section>;
}

export function SbomComparison({ applicationId, onUploaded }: { applicationId: string; onUploaded: () => void }) {
  const [open, setOpen] = useState(false);
  return <details className="card monitoring-card" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>SBOM Comparison &amp; Remediation Verification</summary>
    {open && <ComparisonPanel applicationId={applicationId} onUploaded={onUploaded} />}
  </details>;
}
