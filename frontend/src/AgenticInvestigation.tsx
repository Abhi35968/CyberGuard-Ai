import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { errorMessage, getInvestigation, getInvestigationHistory, recordInvestigationReview, startInvestigation } from './api';
import type { Finding, Page } from './api';
import type { Citation, Claim, Decision, Investigation, InvestigationReport, InvestigationStatus, InvestigationSummary } from './investigation-types';
import { DependencyPath } from './RiskPrioritization';

const statuses: Record<InvestigationStatus, string> = {
  pending: 'Pending', running: 'Running', completed: 'Completed', failed: 'Failed',
  awaiting_review: 'Awaiting human review', approved: 'Approved', rejected: 'Rejected',
  revision_requested: 'Revision requested',
};

const specialists: Record<string, string> = {
  load: 'Load finding and evidence', asset: 'Asset and dependency investigation',
  intelligence: 'Vulnerability intelligence investigation', risk: 'Risk and impact investigation',
  remediation: 'Remediation planning', report: 'Assemble report', workflow: 'Workflow',
};

function active(status: InvestigationStatus | undefined) {
  return status === 'pending' || status === 'running';
}

function evidenceId(id: string) {
  return 'case-reference-' + id.replace(':', '-');
}

function sourceUrl(value: string) {
  if (value.startsWith('/api/v1/')) return value;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

function References({ ids, evidence }: { ids: string[]; evidence: Citation[] }) {
  return <span className="case-citations">{ids.map((id) => {
    const item = evidence.find((ref) => ref.id === id);
    return item && <a key={id} href={'#' + evidenceId(id)}>{item.source.replaceAll('_', ' ')} · {item.record_id}</a>;
  })}</span>;
}

function Claims({ title, claims, evidence }: { title: string; claims: Claim[]; evidence: Citation[] }) {
  if (!claims.length) return null;
  return <div className="case-claims">
    <h4>{title}</h4>
    <ul>{claims.map((claim) => <li key={claim.id}>{claim.text}<References ids={claim.evidence_ids} evidence={evidence} /></li>)}</ul>
  </div>;
}

function SpecialistDetails({ report }: { report: InvestigationReport }) {
  const { asset, intelligence: intel, risk } = report;
  return <>
    <details className="case-specialist">
      <summary>Asset and dependency investigation</summary>
      <p>{asset.context.application_name} · {asset.context.criticality ?? 'Unknown'} criticality · {asset.context.environment ?? 'Unknown environment'} · {asset.context.internet_exposed === null ? 'Exposure unknown' : asset.context.internet_exposed ? 'Internet exposed' : 'Internal'}</p>
      {asset.purl && <p><code>{asset.purl}</code></p>}
      <DependencyPath path={asset.impact.local} />
      <p>Affected application inventories ({asset.impact.affected_application_count})</p>
      {asset.impact.applications.map((item) => <details key={item.application_id}>
        <summary>{item.application_name}</summary><DependencyPath path={item.path} />
      </details>)}
    </details>
    <details className="case-specialist">
      <summary>Vulnerability intelligence investigation</summary>
      <p>{Array.from(new Set([intel.vulnerability_id, ...Object.values(intel.identifiers).flat()])).join(' · ')}</p>
      {intel.advisory_summary && <p>Stored advisory summary · {intel.advisory_summary}</p>}
      <dl className="case-metrics">
        <div><dt>Advisory severity</dt><dd>{intel.advisory_severity ?? 'Unavailable'}</dd></div>
        <div><dt>CVSS base</dt><dd>{intel.cvss ? intel.cvss.score.toFixed(1) : 'Unavailable'}</dd></div>
        <div><dt>EPSS probability</dt><dd>{intel.epss === null ? 'Unavailable' : (intel.epss * 100).toLocaleString(undefined, { maximumFractionDigits: 4 }) + '%'}</dd></div>
        <div><dt>CISA KEV</dt><dd>{intel.kev === null ? 'Unavailable' : intel.kev ? 'Listed' : 'Absent from snapshot'}</dd></div>
      </dl>
      <p>Verified advisory fix candidates · {intel.verified_fixed_versions.join(', ') || 'Unavailable'}</p>
    </details>
    <details className="case-specialist">
      <summary>Risk and impact investigation</summary>
      {risk ? <>
        <p>{risk.policy_version} · {risk.score.toFixed(2)} / 100 · {risk.priority}</p>
        <p>{risk.explanation}</p>
        <ul>{risk.factors.map((factor) => <li key={factor.key}>{factor.points.toFixed(2)} points · {factor.reason}</li>)}</ul>
      </> : <p>A current deterministic risk assessment is unavailable.</p>}
      <p>ML prediction · {report.ml.available ? 'Available' : 'Unavailable'}</p>
    </details>
  </>;
}

function ReportView({ report }: { report: InvestigationReport }) {
  return (
    <div className="case-report">
      <h4>Investigation report</h4>
      <p><strong>{report.asset.package_name}@{report.asset.package_version}</strong> · {report.intelligence.vulnerability_id}</p>
      <p className="analysis-status"><strong>Hosted synthesis · {report.llm.status.replaceAll('_', ' ')}</strong> · {report.llm.detail}</p>
      <Claims title="Confirmed evidence" claims={report.confirmed_facts} evidence={report.evidence} />
      <Claims title="Interpretations" claims={report.interpretations} evidence={report.evidence} />
      {report.warnings.length > 0 && <div className="case-claims"><h4>Unknowns and evidence limits</h4><ul>{report.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul></div>}
      <SpecialistDetails report={report} />
      <div className="case-claims">
        <h4>Remediation options</h4>
        {report.recommendations.length === 0 && <p>The linked evidence was insufficient to propose a remediation.</p>}
        {report.recommendations.map((item) => <details key={item.id} className="case-specialist">
          <summary>{item.title}</summary>
          <p>{item.verification === 'advisory_fixed' ? 'Advisory-listed fix for this finding' : 'Requires engineering validation'} · Compatibility unverified</p>
          {item.related_advisories.length > 0 && <p>Other stored advisories also affect this version · {item.related_advisories.join(', ')}</p>}
          <ul>{item.validation_steps.map((step) => <li key={step}>{step}</li>)}</ul>
          <References ids={item.evidence_ids} evidence={report.evidence} />
        </details>)}
      </div>
      <div className="case-claims"><h4>Engineering next steps</h4><ol>{report.next_steps.map((step) => <li key={step}>{step}</li>)}</ol></div>
      <details className="case-specialist">
        <summary>Supporting evidence ({report.evidence.length})</summary>
        {report.evidence.map((reference) => {
          const url = sourceUrl(reference.source_url);
          return <details key={reference.id} id={evidenceId(reference.id)} className="case-evidence">
            <summary>{reference.source.replaceAll('_', ' ')} · {reference.record_id}{reference.stale ? ' · Stale' : ''}</summary>
            {url && <a href={url} target="_blank" rel="noreferrer">Open source</a>}
            <p>Retrieved <time dateTime={reference.retrieved_at}>{new Date(reference.retrieved_at).toLocaleString()}</time></p>
            {reference.supports.length > 0 && <p>Supports {reference.supports.map((item) => item.replaceAll('_', ' ')).join(', ')}</p>}
            <pre>{JSON.stringify(reference.data, null, 2)}</pre>
          </details>;
        })}
      </details>
    </div>
  );
}

export function AgenticInvestigation({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [detail, setDetail] = useState<Investigation | null>(null);
  const [pending, setPending] = useState<InvestigationSummary | null>(null);
  const [history, setHistory] = useState<Page<InvestigationSummary> | null>(null);
  const [offset, setOffset] = useState(0);
  const [refresh, setRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [statusError, setStatusError] = useState('');
  const [notes, setNotes] = useState('');
  const [decision, setDecision] = useState<Decision | ''>('');

  useEffect(() => {
    const controller = new AbortController();
    getInvestigationHistory(finding.id, offset, controller.signal).then((result) => {
      if (!controller.signal.aborted) {
        setHistory(result);
        setCurrentId((previous) => previous ?? result.items[0]?.id ?? null);
      }
    }).catch((cause) => {
      if (!controller.signal.aborted) setError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [finding.id, offset, refresh]);

  useEffect(() => {
    if (!currentId) return;
    const id = currentId;
    const controller = new AbortController();
    let timer: number | undefined;
    let failures = 0;
    async function poll() {
      try {
        const result = await getInvestigation(id, controller.signal);
        if (controller.signal.aborted) return;
        failures = 0;
        setStatusError('');
        setDetail(result);
        if (active(result.status)) timer = window.setTimeout(poll, 900);
      } catch (cause) {
        if (!controller.signal.aborted) {
          setStatusError(errorMessage(cause));
          failures += 1;
          if (failures < 3) timer = window.setTimeout(poll, 2500);
        }
      }
    }
    void poll();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [currentId, refresh]);

  async function start(retryOf?: string) {
    setBusy(true);
    setError('');
    try {
      const result = await startInvestigation(finding.id, { notes: notes.trim() || undefined, retry_of: retryOf });
      setPending(result);
      setCurrentId(result.id);
      setDetail(null);
      setNotes('');
      setDecision('');
      setOffset(0);
      setRefresh((value) => value + 1);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  async function review(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!detail || !decision) return;
    const fields = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    try {
      setDetail(await recordInvestigationReview(detail.id, {
        decision, reviewer: String(fields.get('reviewer')), notes: String(fields.get('notes') ?? '').trim() || undefined,
      }));
      setDecision('');
      setRefresh((value) => value + 1);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  }

  const status = detail?.status ?? (pending?.id === currentId ? pending?.status : undefined);
  return (
    <section className="investigation-panel" aria-labelledby="investigation-title">
      <div className="analysis-heading">
        <div><h3 id="investigation-title">Agentic investigation</h3><p>{finding.package_name}@{finding.package_version} · {finding.package_ecosystem} · {finding.vulnerability_id}</p></div>
        <button type="button" className="secondary" onClick={onClose}>Close investigation</button>
      </div>
      {error && <p className="error" role="alert">{error} <button type="button" className="secondary" onClick={() => { setError(''); setRefresh((value) => value + 1); }}>Refresh</button></p>}
      {statusError && <p className="error" role="alert">Investigation status unavailable. {statusError} <button type="button" className="secondary" onClick={() => setRefresh((value) => value + 1)}>Refresh investigation status</button></p>}
      <div className="case-actions">
        <label>Investigation notes (optional)<textarea maxLength={2000} value={notes} onChange={(event) => setNotes(event.target.value)} /></label>
        <div className="case-buttons">
          <button type="button" disabled={busy || active(status)} onClick={() => void start()}>Start investigation</button>
          {detail && (status === 'failed' || status === 'revision_requested') && (
            <button type="button" className="secondary" disabled={busy} onClick={() => void start(detail.id)}>Retry investigation</button>
          )}
        </div>
      </div>
      {history && history.total > 0 && <div className="case-history">
        <label>Investigation history
          <select value={history.items.some((item) => item.id === currentId) ? currentId ?? '' : ''} disabled={busy}
            onChange={(event) => { setDetail(null); setCurrentId(event.target.value || null); setDecision(''); }}>
            <option value="">Choose an attempt</option>
            {history.items.map((item) => <option key={item.id} value={item.id}>{new Date(item.created_at).toLocaleString()} · {item.id.slice(0, 8)}</option>)}
          </select>
        </label>
        {history.total > history.limit && <div className="pagination">
          <button type="button" className="secondary" disabled={offset === 0} onClick={() => setOffset(offset - history.limit)}>Newer attempts</button>
          <button type="button" className="secondary" disabled={offset + history.limit >= history.total} onClick={() => setOffset(offset + history.limit)}>Older attempts</button>
        </div>}
      </div>}
      {status && <p className="case-status" role="status">{statuses[status]}</p>}
      {detail?.request.notes && <p className="analysis-status">Request notes · {detail.request.notes}</p>}
      {detail?.error && <p className="error">{detail.error}</p>}
      {detail && detail.steps.length > 0 && <details className="case-specialist">
        <summary>Workflow progress ({detail.steps.length} recorded steps)</summary>
        <ol>{detail.steps.map((step) => <li key={step.node}>{specialists[step.node] ?? step.node} · {step.status}
          {typeof step.result.reason === 'string' && <small> · {step.result.reason}</small>}</li>)}</ol>
      </details>}
      {detail?.report && <ReportView report={detail.report} />}
      {detail?.status === 'awaiting_review' && (
        <form className="case-review" onSubmit={(event) => void review(event)}>
          <h4>Human review</h4>
          <p>This records the decision for engineering follow-up. Applying any change is a separate action.</p>
          <div className="form-row">
            <label>Reviewer name<input name="reviewer" required maxLength={120} /></label>
            <label>Review decision<select required value={decision} onChange={(event) => setDecision(event.target.value as Decision | '')}>
              <option value="">Choose a decision</option><option value="approve">Approve</option>
              <option value="reject">Reject</option><option value="request_revision">Request revision</option>
            </select></label>
          </div>
          <label>Review notes<textarea name="notes" maxLength={2000} required={decision === 'request_revision'} /></label>
          <button type="submit" disabled={busy}>Record review</button>
        </form>
      )}
      {detail?.review && <div className="case-review">
        <h4>Recorded review</h4>
        <p>{detail.review.reviewer} · {new Date(detail.review.reviewed_at).toLocaleString()}</p>
        {detail.review.notes && <p>{detail.review.notes}</p>}
      </div>}
    </section>
  );
}
