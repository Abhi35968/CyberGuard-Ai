import { useEffect, useState } from 'react';
import { errorMessage, getAssessmentHistory, getPrioritizedFindings, getRiskSummary, prioritizeFindings } from './api';
import type { Page } from './api';
import type { Assessment, AssessmentHistory, RiskSummary, Sort, Trace } from './risk-types';

const labels: Record<string, string> = {
  cvss: 'CVSS', epss: 'EPSS', kev: 'CISA KEV', criticality: 'Application criticality',
  environment: 'Application environment', internet_exposure: 'Internet exposure',
  dependency: 'Dependency depth', shared_impact: 'Shared impact', kev_floor: 'KEV minimum',
};

function factorLabel(key: string) {
  return labels[key] ?? key;
}

function formatProbability(value: number | null) {
  return value === null ? 'Unavailable' : (value * 100).toLocaleString(undefined, { maximumFractionDigits: 4 }) + '%';
}

export function DependencyPath({ path }: { path: Trace }) {
  return (
    <div className="dependency-trace">
      <p className="analysis-status">
        {path.relationship === 'unknown' ? 'Relationship unknown' : path.relationship + ' dependency'}
        {' · '}Depth {path.depth ?? 'unknown'} · Paths {path.path_count ?? 'unknown'}
      </p>
      {path.shortest_path.length ? (
        <ol aria-label="Shortest observed dependency path" className="dependency-path">
          {path.shortest_path.map((node, index) => <li key={node.component_id}>
            {index > 0 && <span aria-hidden="true" className="path-arrow">→</span>}
            <span className="path-node">{node.name}{node.version && <small>@{node.version}</small>}</span>
          </li>)}
        </ol>
      ) : <p className="analysis-status">The inventory contains no declared route from the application root.</p>}
      {!path.graph_complete && <p className="analysis-status">SBOM dependency coverage is incomplete.</p>}
      {path.cyclic_path_region && <p className="analysis-status">A cycle on a route to this component makes the path count unavailable.</p>}
      {path.path_count_overflow && <p className="analysis-status">The path count exceeds the exact display limit.</p>}
    </div>
  );
}

function RiskDetail({ row, onClose }: { row: Assessment; onClose: () => void }) {
  const [history, setHistory] = useState<AssessmentHistory | null>(null);
  const [selected, setSelected] = useState(row.id);
  const [error, setError] = useState('');
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    getAssessmentHistory(row.finding_id, offset, controller.signal).then((result) => {
      if (!controller.signal.aborted) {
        setHistory(result);
        setSelected((current) => result.items.some((item) => item.id === current) ? current : result.items[0]?.id ?? '');
      }
    }).catch((cause) => {
      if (!controller.signal.aborted) setError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [row.finding_id, offset]);
  const details = history?.items.find((item) => item.id === selected);
  const assessment = details ?? row;
  const { context, impact } = assessment;

  return (
    <section className="evidence-panel risk-detail" aria-labelledby="risk-detail-title">
      <div className="analysis-heading">
        <h4 id="risk-detail-title">Risk assessment</h4>
        <button type="button" className="secondary" onClick={onClose}>Close assessment</button>
      </div>
      <p><strong>{assessment.package_name}@{assessment.package_version}</strong> · {assessment.vulnerability_id}</p>
      <p className="analysis-status">Organizational risk {assessment.score.toFixed(2)} / 100 · {assessment.priority} priority · {assessment.policy_version}</p>
      {assessment.previously_confirmed && <p className="analysis-status">Previous OSV confirmation</p>}
      <p className="risk-explanation">{assessment.explanation}</p>
      <p className="analysis-status">{context.application_name} · {context.criticality ?? 'Unknown'} criticality · {context.environment ?? 'Unknown environment'} · {context.internet_exposed === null ? 'Exposure unknown' : context.internet_exposed ? 'Internet exposed' : 'Internal'}</p>
      {assessment.missing.length > 0 && <p className="analysis-status">Missing information · {assessment.missing.map(factorLabel).join(', ')}</p>}
      {assessment.source_listed_fix && <p className="analysis-status">The advisory lists a fixed version.</p>}
      <h5>Dependency path</h5>
      <DependencyPath path={impact.local} />
      <h5>Affected applications ({impact.affected_application_count})</h5>
      <ul className="affected-applications">
        {impact.applications.map((application) => <li key={application.application_id}>
          <details><summary>{application.application_name} · {application.occurrences} occurrence(s)</summary>
            <DependencyPath path={application.path} />
          </details>
        </li>)}
      </ul>
      <h5>Factor contributions</h5>
      {error && <p role="alert" className="error">{error}</p>}
      {!history && !error && <p role="status">Loading factor contributions…</p>}
      {details && <div className="table-wrap"><table>
        <thead><tr><th>Factor</th><th>Points</th><th>Evidence and context</th></tr></thead>
        <tbody>{details.factors.map((factor) => <tr key={factor.key}>
          <th scope="row">{factorLabel(factor.key)}</th><td>{factor.points.toFixed(2)}</td>
          <td>{factor.reason}{factor.evidence_ids.length > 0 && <small>Stored evidence · {factor.evidence_ids.length} record(s)</small>}</td>
        </tr>)}</tbody>
      </table></div>}
      {history && history.total > 1 && <div className="assessment-history">
        <label>Assessment history
          <select value={selected} onChange={(event) => setSelected(event.target.value)}>
            {history.items.map((item) => <option key={item.id} value={item.id}>{new Date(item.scored_at).toLocaleString()} · {item.policy_version} · {item.score.toFixed(2)}</option>)}
          </select>
        </label>
        {history.total > history.limit && <div className="pagination">
          <button type="button" className="secondary" disabled={offset === 0} onClick={() => setOffset(offset - history.limit)}>Newer assessments</button>
          <button type="button" className="secondary" disabled={offset + history.limit >= history.total} onClick={() => setOffset(offset + history.limit)}>Older assessments</button>
        </div>}
      </div>}
    </section>
  );
}

export function RiskPrioritization({ scanId, revision, onPrioritized }: {
  scanId: string; revision: string | null; onPrioritized: () => void;
}) {
  const [summary, setSummary] = useState<RiskSummary | null>(null);
  const [page, setPage] = useState<Page<Assessment> | null>(null);
  const [offset, setOffset] = useState(0);
  const [sort, setSort] = useState<Sort>('risk');
  const [direction, setDirection] = useState<'asc' | 'desc'>('desc');
  const [selected, setSelected] = useState<Assessment | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [fetchError, setFetchError] = useState('');
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setSummary(null);
    getRiskSummary(scanId, controller.signal).then((result) => {
      if (!controller.signal.aborted) setSummary(result);
    }).catch((cause) => {
      if (!controller.signal.aborted) setError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [scanId, revision]);

  useEffect(() => {
    if (!summary?.assessed_findings) return;
    const controller = new AbortController();
    setFetchError('');
    setPage(null);
    getPrioritizedFindings(scanId, { offset, sort, direction }, controller.signal).then((result) => {
      if (!controller.signal.aborted) setPage(result);
    }).catch((cause) => {
      if (!controller.signal.aborted) setFetchError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [scanId, offset, sort, direction, summary, refresh]);

  function sortBy(next: Sort) {
    setOffset(0);
    setDirection(sort === next && direction === 'desc' ? 'asc' : 'desc');
    setSort(next);
  }

  async function run() {
    setBusy(true);
    setError('');
    setSelected(null);
    try {
      setSummary(await prioritizeFindings(scanId));
      onPrioritized();
      setOffset(0);
      setRefresh((value) => value + 1);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  function sortOrder(column: Sort) {
    return sort !== column ? 'none' : direction === 'desc' ? 'descending' : 'ascending';
  }

  return (
    <section className="risk-ranking" aria-labelledby="risk-ranking-title">
      <div className="analysis-heading">
        <div><h4 id="risk-ranking-title">Organizational risk ranking</h4>
          {summary && <p className="analysis-status">{summary.assessed_findings} of {summary.total_findings} findings assessed · {summary.policy_version}</p>}
        </div>
        <button type="button" disabled={busy} onClick={() => void run()}>{busy ? 'Prioritizing…' : 'Prioritize findings'}</button>
      </div>
      {error && <p role="alert" className="error">{error}</p>}
      {fetchError && <p role="alert" className="error">{fetchError} <button type="button" className="secondary" onClick={() => setRefresh((value) => value + 1)}>Retry rankings</button></p>}
      {summary && summary.assessed_findings > 0 && <>
        <dl className="metrics analysis-metrics">
          {(['critical', 'high', 'medium', 'low'] as const).map((priority) => <div key={priority}><dt className="priority-label">{priority}</dt><dd>{summary.priority_counts[priority]}</dd></div>)}
          <div><dt>Affected applications</dt><dd>{summary.affected_application_count ?? 'Unknown'}</dd></div>
        </dl>
        {!page && !fetchError && <p role="status">Loading risk rankings…</p>}
        {page && <>
          <div className="table-wrap"><table aria-label="Prioritized findings">
            <thead><tr>
              <th>Package and advisory</th><th aria-sort={sortOrder('risk')}><button type="button" className="sort-button" onClick={() => sortBy('risk')}>Risk score</button></th><th>Priority</th>
              <th aria-sort={sortOrder('cvss')}><button type="button" className="sort-button" onClick={() => sortBy('cvss')}>CVSS base</button></th>
              <th aria-sort={sortOrder('epss')}><button type="button" className="sort-button" onClick={() => sortBy('epss')}>EPSS probability</button></th>
              <th>KEV</th><th>Dependency</th><th>Applications</th><th>Details</th>
            </tr></thead>
            <tbody>{page.items.map((item) => <tr key={item.id}>
              <th scope="row">{item.package_name}@{item.package_version}<small>{item.vulnerability_id}</small></th>
              <td>{item.score.toFixed(2)}<small> / 100</small></td>
              <td><span className={'severity severity-' + item.priority}>{item.priority}</span></td>
              <td>{item.cvss ? item.cvss.score.toFixed(1) : 'Unavailable'}{item.cvss?.severity && <small>{item.cvss.severity.toLowerCase()}</small>}</td>
              <td>{formatProbability(item.epss)}</td>
              <td>{item.kev === null ? 'Unavailable' : item.kev ? 'Listed' : 'Absent'}</td>
              <td className="priority-label">{item.impact.local.relationship}</td><td>{item.impact.affected_application_count}</td>
              <td><button type="button" className="secondary" onClick={() => setSelected(item)}>View risk</button>{item.missing.length > 0 && <small>{item.missing.length} missing factor(s)</small>}</td>
            </tr>)}</tbody>
          </table></div>
          {page.total > page.limit && <div className="pagination">
            <button type="button" className="secondary" disabled={offset === 0} onClick={() => setOffset(offset - page.limit)}>Previous ranking page</button>
            <span>{offset + 1}–{offset + page.items.length} of {page.total}</span>
            <button type="button" className="secondary" disabled={offset + page.limit >= page.total} onClick={() => setOffset(offset + page.limit)}>Next ranking page</button>
          </div>}
        </>}
      </>}
      {selected && <RiskDetail key={selected.id} row={selected} onClose={() => setSelected(null)} />}
    </section>
  );
}
