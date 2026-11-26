import { useEffect, useState } from 'react';
import { AgenticInvestigation } from './AgenticInvestigation';
import { RiskPrioritization } from './RiskPrioritization';
import { MlInsights } from './MlInsights';
import { errorMessage, getFinding, getFindings, getVulnerabilitySummary, startAnalysis } from './api';
import type { EcosystemFilter, Finding, FindingDetail, Page, VulnerabilitySummary } from './api';

const statusLabels: Record<string, string> = {
  not_started: 'Ready to analyze',
  running: 'Analyzing package versions…',
  completed: 'Analysis complete',
  partial: 'Analysis incomplete',
  unavailable: 'Detection source unavailable',
  failed: 'Analysis failed',
};

function probability(value: number | null): string {
  return value === null ? 'Unavailable' : (value * 100).toLocaleString(undefined, { maximumFractionDigits: 4 }) + '%';
}

function kevLabel(value: boolean | null): string {
  return value === null ? 'Unavailable' : value ? 'Listed' : 'Not listed';
}

function sourceLink(value: string): string | undefined {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.href : undefined;
  } catch {
    return;
  }
}

function FindingEvidence({ id, onClose }: { id: string; onClose: () => void }) {
  const [detail, setDetail] = useState<FindingDetail | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    const controller = new AbortController();
    getFinding(id, controller.signal).then(setDetail).catch((cause) => {
      if (!controller.signal.aborted) setError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [id]);

  return (
    <section className="evidence-panel" aria-labelledby="evidence-title">
      <div className="analysis-heading"><h4 id="evidence-title">Finding evidence</h4><button type="button" className="secondary" onClick={onClose}>Close</button></div>
      {error && <p role="alert" className="error">{error}</p>}
      {!detail && !error && <p role="status">Loading evidence…</p>}
      {detail && <>
        <p><strong>{detail.package_name}@{detail.package_version}</strong> · {detail.package_ecosystem} · {detail.vulnerability_id}</p>
        {detail.summary && <p>{detail.summary}</p>}
        {detail.purl && <p><code>{detail.purl}</code></p>}
        {detail.details && <details><summary>Advisory details</summary><p className="advisory-text">{detail.details}</p></details>}
        <p className="finding-fixes">Source-listed fixed versions: {detail.fixed_versions.length ? detail.fixed_versions.join(', ') : 'Unavailable'}</p>
        {detail.affected_ranges.length > 0 ? (
          <details><summary>Affected range</summary><pre>{JSON.stringify(detail.affected_ranges, null, 2)}</pre></details>
        ) : <p>Comparable affected range unavailable. This finding applies to the exact installed version shown above.</p>}
        <ul className="evidence-list">
          {detail.evidence.map((item) => {
            const link = sourceLink(item.url);
            return <li key={item.id}>
              <div>{link && item.source !== 'osv_query' ? <a href={link} target="_blank" rel="noreferrer">{item.source.toUpperCase()}</a> : item.source.toUpperCase()} <span className="muted">· {item.freshness}</span></div>
              <div className="muted">Retrieved <time dateTime={item.retrieved_at}>{new Date(item.retrieved_at).toLocaleString()}</time></div>
              {item.source_timestamp && <div className="muted">Source date <time dateTime={item.source_timestamp}>{new Date(item.source_timestamp).toISOString().slice(0, 10)}</time></div>}
              <details><summary>Source payload</summary><pre>{JSON.stringify(item.payload, null, 2)}</pre></details>
            </li>;
          })}
        </ul>
      </>}
    </section>
  );
}

export function Vulnerabilities({ scanId }: { scanId: string }) {
  const [riskRevision, setRiskRevision] = useState(0);
  const [summary, setSummary] = useState<VulnerabilitySummary | null>(null);
  const [page, setPage] = useState<Page<Finding> | null>(null);
  const [offset, setOffset] = useState(0);
  const [ecosystem, setEcosystem] = useState<EcosystemFilter>('');
  const [submitting, setSubmitting] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<string | null>(null);
  const [investigateFinding, setInvestigateFinding] = useState<Finding | null>(null);
  const [statusError, setStatusError] = useState('');
  const [startError, setStartError] = useState('');
  const [findingsError, setFindingsError] = useState('');
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let timer: number | undefined;
    let failures = 0;
    async function poll() {
      try {
        const result = await getVulnerabilitySummary(scanId, controller.signal);
        if (controller.signal.aborted) return;
        failures = 0;
        setSummary(result);
        setStatusError('');
        if (result.status === 'running') timer = window.setTimeout(poll, 1000);
      } catch (cause) {
        if (!controller.signal.aborted) {
          setStatusError(errorMessage(cause));
          failures += 1;
          if (failures < 3) timer = window.setTimeout(poll, 4000);
        }
      }
    }
    if (!submitting) void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [scanId, refresh, submitting]);

  const revision = summary?.analysis_timestamp;
  const status = summary?.status;
  useEffect(() => {
    if (!status || status === 'running' || status === 'not_started') return;
    const controller = new AbortController();
    setPage(null);
    setFindingsError('');
    getFindings(scanId, offset, controller.signal, ecosystem).then((result) => {
      if (!controller.signal.aborted) setPage(result);
    }).catch((cause) => {
      if (!controller.signal.aborted) setFindingsError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [scanId, status, revision, offset, ecosystem]);

  async function analyze() {
    setSubmitting(true);
    setSelectedFinding(null);
    setInvestigateFinding(null);
    setStartError('');
    try {
      const next = await startAnalysis(scanId);
      setOffset(0);
      setPage(null);
      setSummary(next);
      setRefresh((value) => value + 1);
    } catch (cause) {
      setStartError(errorMessage(cause));
    } finally {
      setSubmitting(false);
    }
  }

  const running = submitting || status === 'running';
  const finished = Boolean(status && status !== 'running' && status !== 'not_started');
  const unavailable = status === 'unavailable' || status === 'failed';
  const coverage = summary?.enrichment_coverage;
  return (
    <section className="card analysis-card" aria-labelledby="analysis-title">
      <div className="analysis-heading">
        <div><h3 id="analysis-title">Vulnerability analysis</h3>
          <p role="status" className="analysis-status">{statusError ? 'Analysis status unavailable' : running ? statusLabels.running : status ? statusLabels[status] : 'Loading analysis status…'}</p></div>
        <button type="button" disabled={running} onClick={() => void analyze()}>
          {running ? 'Analyzing…' : 'Analyze vulnerabilities'}
        </button>
      </div>
      {statusError && <p role="alert" className="error">{statusError} <button type="button" className="secondary" onClick={() => setRefresh((value) => value + 1)}>Refresh analysis status</button></p>}
      {startError && <p role="alert" className="error">{startError}</p>}
      {finished && summary && <>
        <dl className="metrics analysis-metrics">
          <div><dt>Components analyzed</dt><dd>{summary.components_analyzed}</dd></div>
          <div><dt>Components skipped</dt><dd>{summary.components_skipped}</dd></div>
          <div><dt>Advisories found</dt><dd>{summary.vulnerabilities_detected ?? 'Unavailable'}</dd></div>
          <div><dt>KEV-listed CVEs</dt><dd>{summary.kev_count ?? 'Unavailable'}</dd></div>
        </dl>
        {summary.severity_counts && (
          <p className="analysis-status">{Object.entries(summary.severity_counts).map(([level, count]) => level + ' ' + count).join(' · ')}</p>
        )}
        <p className="analysis-status">{Object.entries(summary.component_outcomes).map(([kind, count]) => kind.replaceAll('_', ' ') + ' ' + count).join(' · ')}</p>
        {coverage && coverage.cve_count > 0 && (
          <p className="analysis-status">Enrichment coverage · {Object.entries(coverage.available).map(([source, count]) => source.toUpperCase() + ' ' + count + '/' + coverage.cve_count).join(' · ')}</p>
        )}
        {summary.analysis_timestamp && <p className="analysis-status">Updated {new Date(summary.analysis_timestamp).toLocaleString()}</p>}
        {Object.entries(summary.source_failures).map(([source, errors]) => (
          <p key={source} className="error">{source.toUpperCase()} · {errors.join(' ')}</p>
        ))}
        {findingsError && <p role="alert" className="error">{findingsError}</p>}
        {((summary.findings_detected ?? 0) > 0 || Boolean(page?.total) || ecosystem !== '') && <>
          <RiskPrioritization key={revision ?? scanId} scanId={scanId} revision={summary.analysis_timestamp} onPrioritized={() => setRiskRevision((value) => value + 1)} />
          <MlInsights key={(revision ?? scanId) + '-ml'} scanId={scanId} riskRevision={riskRevision} />
          <label>Findings ecosystem
            <select value={ecosystem} onChange={(event) => {
              setEcosystem(event.target.value as EcosystemFilter);
              setOffset(0);
              setSelectedFinding(null);
              setInvestigateFinding(null);
            }}>
              <option value="">All ecosystems</option>
              <option value="npm">npm</option>
              <option value="pypi">PyPI</option>
            </select>
          </label>
        </>}
        {!page && !findingsError && <p role="status">Loading findings…</p>}
        {page && page.total === 0 && (
          ecosystem ? <p className="analysis-empty">No findings match this ecosystem filter.</p> :
          <p className="analysis-empty">{unavailable || status === 'partial' || summary.components_analyzed === 0 ? 'No confirmed findings are available for this run.' : 'OSV returned no matching advisories for the analyzed components.'}</p>
        )}
        {page && page.total > 0 && <>
          <div className="table-wrap"><table>
            <thead><tr><th>Package</th><th>Ecosystem</th><th>Identifiers</th><th>Severity</th><th>KEV</th><th>EPSS probability</th><th>Evidence</th></tr></thead>
            <tbody>{page.items.map((finding) => <tr key={finding.id}>
              <th scope="row">{finding.package_name}<small>{finding.package_version}</small></th>
              <td>{finding.package_ecosystem}</td>
              <td><code>{Array.from(new Set([finding.vulnerability_id, ...finding.identifiers.cve, ...finding.identifiers.ghsa])).join(', ')}</code>{finding.match_status === 'previously_confirmed' && <small>Previous confirmation</small>}</td>
              <td><span className={'severity severity-' + (finding.severity ?? 'unknown')}>{finding.severity ?? 'Unavailable'}</span></td>
              <td>{kevLabel(finding.kev)}</td><td>{probability(finding.epss)}</td>
              <td><div className="case-buttons">
                <button type="button" className="secondary" aria-expanded={selectedFinding === finding.id} onClick={() => setSelectedFinding(finding.id)}>Inspect</button>
                <button type="button" className="secondary" aria-expanded={investigateFinding?.id === finding.id} onClick={() => setInvestigateFinding(finding)}>Investigate</button>
              </div></td>
            </tr>)}</tbody>
          </table></div>
          {page.total > page.limit && <div className="pagination">
            <button type="button" className="secondary" disabled={page.offset === 0} onClick={() => setOffset(page.offset - page.limit)}>Previous</button>
            <span>{page.offset + 1}–{page.offset + page.items.length} of {page.total}</span>
            <button type="button" className="secondary" disabled={page.offset + page.limit >= page.total} onClick={() => setOffset(page.offset + page.limit)}>Next</button>
          </div>}
        </>}
        {selectedFinding && <FindingEvidence key={selectedFinding} id={selectedFinding} onClose={() => setSelectedFinding(null)} />}
        {investigateFinding && <AgenticInvestigation key={investigateFinding.id} finding={investigateFinding} onClose={() => setInvestigateFinding(null)} />}
      </>}
    </section>
  );
}
