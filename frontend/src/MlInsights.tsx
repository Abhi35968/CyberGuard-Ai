import { useEffect, useState } from 'react';
import { errorMessage, getMlModelInfo, getScanMlSummary } from './api';
import type { ModelInfo, ScanMLSummary } from './ml-types';

const methodNames: Record<string, string> = {
  cvss_only: 'CVSS only',
  cvss_epss_kev: 'CVSS + EPSS + KEV',
  cg_risk_neutral_context: 'CyberGuard risk with neutral context',
  epss_only: 'EPSS only',
  logistic_regression: 'Logistic regression',
  random_forest: 'Random forest',
};

const featureLabels: Record<string, string> = {
  epss: 'Current EPSS', epss_percentile: 'Current EPSS percentile',
  epss_previous: 'Previous EPSS', epss_delta: 'EPSS change',
  cvss: 'Initial CVSS', nvd_age_days: 'Days since NVD receipt',
  missingindicator_cvss: 'CVSS missing', missingindicator_nvd_age_days: 'NVD receipt age missing',
};

function displayMetric(value: number) {
  return value.toFixed(4);
}

export function MlInsights({ scanId, riskRevision }: { scanId: string; riskRevision: number }) {
  const [open, setOpen] = useState(false);
  const [info, setInfo] = useState<ModelInfo | null>(null);
  const [summary, setSummary] = useState<ScanMLSummary | null>(null);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setError('');
    Promise.all([
      getMlModelInfo(controller.signal),
      getScanMlSummary(scanId, offset, controller.signal),
    ]).then(([model, page]) => {
      if (!controller.signal.aborted) {
        setInfo(model);
        setSummary(page);
      }
    }).catch((cause) => {
      if (!controller.signal.aborted) setError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [scanId, offset, open, riskRevision, retry]);

  const holdout = info?.partitions.test;
  return (
    <details className="ml-insights" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>Machine learning insights</summary>
      {open && <section aria-label="Machine learning insights">
        {error && <p className="error" role="alert">{error} <button className="secondary" type="button" onClick={() => setRetry((value) => value + 1)}>Retry</button></p>}
        {!info && !error && <p role="status" className="analysis-status">Loading experiment details…</p>}
        {info && <>
          <p className="ml-status" role="status">Live ML unavailable{info.version ? ' · ' + info.version : ''}</p>
          <ul className="ml-notes">{info.deployment_notes.map((note) => <li key={note}>{note}</li>)}</ul>
          {info.target && <p className="analysis-status">Experiment target · {info.target}</p>}
          {holdout && <>
            <h4>Held-out evaluation</h4>
            <p className="analysis-status">{holdout.start} to {holdout.end} · {holdout.rows.toLocaleString()} CVEs · {holdout.positive} KEV additions</p>
            <div className="table-wrap"><table aria-label="Held-out model evaluation">
              <thead><tr><th>Method</th><th>Average precision</th><th>ROC-AUC</th><th>Precision@{info.review_budget_per_month}</th></tr></thead>
              <tbody>{Object.entries(info.evaluation).flatMap(([method, metrics]) => typeof metrics === 'number' ? [] : [
                <tr key={method}><th scope="row">{methodNames[method] ?? method}</th><td>{displayMetric(metrics.average_precision)}</td>
                  <td>{displayMetric(metrics.roc_auc)}</td><td>{displayMetric(metrics.precision_at_k)}</td></tr>,
              ])}</tbody>
            </table></div>
          </>}
          {info.feature_importance.logistic_regression?.length > 0 && <>
            <h4>Largest logistic regression coefficients</h4>
            <p className="analysis-status">Standardized training associations. These values describe the fitted model.</p>
            <ul className="ml-notes">{info.feature_importance.logistic_regression.slice(0, 3).map((item) => (
              <li key={item.feature}>{featureLabels[item.feature] ?? item.feature} · {item.value.toFixed(3)}</li>
            ))}</ul>
          </>}
        </>}
        {summary && summary.total > 0 && <>
          <h4>Finding scores</h4>
          <div className="table-wrap"><table aria-label="Finding scores and ML availability">
            <thead><tr><th>Finding</th><th>Deterministic risk</th><th>ML ranking score</th></tr></thead>
            <tbody>{summary.items.map((item) => <tr key={item.finding_id}>
              <th scope="row">{item.package_name}@{item.package_version}<small>{item.vulnerability_id}</small></th>
              <td>{item.deterministic_risk_score === null ? 'Unassessed' : item.deterministic_risk_score.toFixed(2) + ' / 100'}{item.deterministic_policy_version && <small>{item.deterministic_policy_version}</small>}</td>
              <td>Unavailable</td>
            </tr>)}</tbody>
          </table></div>
          {summary.total > summary.limit && <div className="pagination">
            <button className="secondary" type="button" disabled={offset === 0} onClick={() => setOffset(offset - summary.limit)}>Previous findings</button>
            <button className="secondary" type="button" disabled={offset + summary.limit >= summary.total} onClick={() => setOffset(offset + summary.limit)}>More findings</button>
          </div>}
        </>}
      </section>}
    </details>
  );
}
