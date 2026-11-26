import { StrictMode, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { createRoot } from 'react-dom/client';
import { createApplication, errorMessage, getInventorySummary, listApplications, listScans, uploadSbom } from './api';
import type { Application, Page, ScanEntry, ScanUpload } from './api';
import { Inventory } from './Inventory';
import { Monitoring } from './Monitoring';
import { SbomComparison } from './SbomComparison';
import './style.css';

function App() {
  const [applications, setApplications] = useState<Application[]>([]);
  const [selected, setSelected] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<{ scan: ScanUpload; filename: string } | null>(null);
  const [busy, setBusy] = useState<'create' | 'upload' | 'open' | null>(null);
  const [createError, setCreateError] = useState('');
  const [uploadError, setUploadError] = useState('');
  const [listError, setListError] = useState('');
  const [loading, setLoading] = useState(true);
  const [listAttempt, setListAttempt] = useState(0);
  const [scans, setScans] = useState<Page<ScanEntry> | null>(null);
  const [scanOffset, setScanOffset] = useState(0);
  const [scanError, setScanError] = useState('');
  const [scanRefresh, setScanRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setListError('');
    listApplications(controller.signal).then((items) => {
      if (controller.signal.aborted) return;
      setApplications(items);
      setSelected((id) => items.some((item) => item.id === id) ? id : items[0]?.id ?? '');
    }).catch((cause) => {
      if (!controller.signal.aborted) setListError(errorMessage(cause));
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, [listAttempt]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    setScans(null);
    setScanError('');
    listScans(selected, scanOffset, controller.signal).then((items) => {
      if (!controller.signal.aborted) setScans(items);
    }).catch((cause) => {
      if (!controller.signal.aborted) setScanError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [selected, scanOffset, scanRefresh]);

  async function register(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const values = new FormData(form);
    setBusy('create');
    setCreateError('');
    try {
      const application = await createApplication({
        name: String(values.get('name')).trim(),
        description: String(values.get('description')).trim() || null,
        criticality: String(values.get('criticality')),
        environment: String(values.get('environment')).trim(),
        internet_exposed: values.has('internet_exposed'),
      });
      setApplications((items) => [...items, application].sort((a, b) => a.name.localeCompare(b.name)));
      setSelected(application.id);
      setScanOffset(0);
      setResult(null);
      setUploadError('');
      form.reset();
    } catch (cause) {
      setCreateError(errorMessage(cause));
    } finally {
      setBusy(null);
    }
  }

  async function importSbom(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file || !selected) return;
    setBusy('upload');
    setUploadError('');
    try {
      const scan = await uploadSbom(selected, file);
      setResult({ scan, filename: file.name });
      setScanOffset(0);
      setScanRefresh((value) => value + 1);
    } catch (cause) {
      setUploadError(errorMessage(cause));
    } finally {
      setBusy(null);
    }
  }

  async function openScan(id: string) {
    const entry = scans?.items.find((item) => item.id === id);
    if (!entry) return;
    setBusy('open');
    setScanError('');
    try {
      const summary = await getInventorySummary(entry.id);
      setResult({
        scan: { scan_id: entry.id, status: entry.status, summary },
        filename: entry.original_filename,
      });
    } catch (cause) {
      setScanError(errorMessage(cause));
    } finally {
      setBusy(null);
    }
  }

  const active = applications.find((application) => application.id === selected);
  return (
    <>
      <header className="site-header"><span className="brand-mark" aria-hidden="true" />CyberGuard AI</header>
      <main>
        <h1>Software inventory</h1>
        <p className="intro">Register an application and import a CycloneDX SBOM to inspect its dependencies.</p>
        <div className="workspace">
          <section className="card" aria-labelledby="register-title">
            <h2 id="register-title">Register application</h2>
            <form onSubmit={register}>
              <fieldset disabled={busy !== null || loading}>
                <label>Application name<input name="name" maxLength={120} required /></label>
                <label>Description <span className="muted">(optional)</span><textarea name="description" rows={2} maxLength={2000} /></label>
                <div className="form-row">
                  <label>Environment<input name="environment" defaultValue="development" maxLength={80} required /></label>
                  <label>Criticality<select name="criticality" defaultValue="medium"><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option></select></label>
                </div>
                <label className="checkbox"><input name="internet_exposed" type="checkbox" /> Internet exposed</label>
                <button type="submit">{busy === 'create' ? 'Creating…' : 'Create application'}</button>
              </fieldset>
              {createError && <p role="alert" className="error">{createError}</p>}
            </form>
          </section>
          <section className="card" aria-labelledby="upload-title">
            <h2 id="upload-title">Import SBOM</h2>
            {listError && <p role="alert" className="error">{listError} <button className="secondary" onClick={() => setListAttempt((value) => value + 1)}>Retry</button></p>}
            <form onSubmit={importSbom}>
              <fieldset disabled={busy !== null || loading || applications.length === 0}>
                <label>Registered application
                  <select value={selected} required onChange={(event) => {
                    setSelected(event.target.value);
                    setScans(null);
                    setScanOffset(0);
                    setResult(null);
                    setUploadError('');
                  }}>
                    {applications.length === 0 && <option value="">{loading ? 'Loading…' : 'No applications registered'}</option>}
                    {applications.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
                  </select>
                </label>
                {active && <p className="application-context">{active.environment} · {active.criticality} criticality · {active.internet_exposed ? 'Internet exposed' : 'Internal'}</p>}
                <label className="upload-field">CycloneDX JSON file
                  <input type="file" accept=".json,application/json" required aria-describedby="file-help" onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
                  <small id="file-help">Supports CycloneDX 1.5 and 1.6 with npm and PyPI packages.</small>
                </label>
                <button type="submit" disabled={!file || !selected}>{busy === 'upload' ? 'Importing…' : 'Upload SBOM'}</button>
              </fieldset>
              {uploadError && <p role="alert" className="error">{uploadError}</p>}
            </form>
            {selected && <div className="saved-scans">
              {scanError && <p role="alert" className="error">{scanError} <button type="button" className="secondary" onClick={() => setScanRefresh((value) => value + 1)}>Retry</button></p>}
              <label>Saved scans
                <select value={scans?.items.some((item) => item.id === result?.scan.scan_id) ? result?.scan.scan_id : ''} disabled={busy !== null || !scans?.items.length} onChange={(event) => void openScan(event.target.value)}>
                  <option value="">{scanError ? 'Saved scans unavailable' : scans?.items.length ? 'Choose a scan' : scans ? 'No saved scans' : 'Loading scans…'}</option>
                  {scans?.items.map((item) => <option key={item.id} value={item.id}>{item.original_filename} · {new Date(item.created_at).toLocaleString()} · {item.id.slice(0, 8)}</option>)}
                </select>
              </label>
              {scans && scans.total > scans.limit && <div className="pagination">
                <button type="button" className="secondary" disabled={scanOffset === 0 || busy !== null} onClick={() => setScanOffset(scanOffset - scans.limit)}>Newer</button>
                <button type="button" className="secondary" disabled={scanOffset + scans.limit >= scans.total || busy !== null} onClick={() => setScanOffset(scanOffset + scans.limit)}>Older</button>
              </div>}
            </div>}
          </section>
        </div>
        {selected && <Monitoring key={'monitoring-' + selected} applicationId={selected} inventoryRevision={result?.scan.scan_id} />}
        {selected && <SbomComparison key={'comparison-' + selected} applicationId={selected} onUploaded={() => setScanRefresh((value) => value + 1)} />}
        {result && <Inventory key={result.scan.scan_id} scan={result.scan} filename={result.filename} />}
      </main>
    </>
  );
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
