import { useEffect, useState } from 'react';
import type { Component, Dependency, EcosystemFilter, Page, ScanUpload } from './api';
import { errorMessage, inventoryPage } from './api';
import { Vulnerabilities } from './Vulnerabilities';

const identityLabels: Record<string, string> = {
  missing_identity: 'Registry identity unresolved',
  missing_version: 'Installed version missing',
  invalid_version: 'Installed version unresolved',
  unsupported_ecosystem: 'Ecosystem unsupported',
  unsupported_package_identity: 'Registry identity unsupported',
};

function useInventoryPage<Item>(scanId: string, resource: 'components' | 'dependencies') {
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<Page<Item> | null>(null);
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const [ecosystem, setEcosystem] = useState<EcosystemFilter>('');

  useEffect(() => {
    const controller = new AbortController();
    setError('');
    setPage(null);
    inventoryPage<Item>(scanId, resource, offset, controller.signal, ecosystem).then((result) => {
      if (!controller.signal.aborted) setPage(result);
    }).catch((cause) => {
      if (!controller.signal.aborted) setError(errorMessage(cause));
    });
    return () => controller.abort();
  }, [scanId, resource, offset, attempt, ecosystem]);

  function filterEcosystem(value: EcosystemFilter) {
    setOffset(0);
    setEcosystem(value);
  }
  return { page, error, setOffset, ecosystem, filterEcosystem, retry: () => setAttempt((value) => value + 1) };
}

function Pagination({ page, setOffset }: { page: Page<unknown>; setOffset: (offset: number) => void }) {
  if (page.total <= page.limit) return null;
  return (
    <div className="pagination">
      <span>{page.offset + 1}–{page.offset + page.items.length} of {page.total}</span>
      <button type="button" className="secondary" disabled={page.offset === 0} onClick={() => setOffset(page.offset - page.limit)}>Previous</button>
      <button type="button" className="secondary" disabled={page.offset + page.limit >= page.total} onClick={() => setOffset(page.offset + page.limit)}>Next</button>
    </div>
  );
}

function Components({ scanId }: { scanId: string }) {
  const { page, error, retry, setOffset, ecosystem, filterEcosystem } = useInventoryPage<Component>(scanId, 'components');
  return (
    <section className="card table-card" aria-labelledby="components-title">
      <h3 id="components-title">Components</h3>
      <label>Component ecosystem
        <select value={ecosystem} onChange={(event) => filterEcosystem(event.target.value as EcosystemFilter)}>
          <option value="">All ecosystems</option>
          <option value="npm">npm</option>
          <option value="pypi">PyPI</option>
        </select>
      </label>
      {error ? <p role="alert">{error} <button className="secondary" onClick={retry}>Retry</button></p> :
        !page ? <p role="status">Loading components…</p> :
        !page.items.length ? <p>No components match this ecosystem filter.</p> :
        <><div className="table-wrap"><table>
          <thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Scope</th><th>Package URL</th></tr></thead>
          <tbody>{page.items.map((item) => (
            <tr key={item.id}>
              <th scope="row">{item.name}{item.original_name && item.original_name !== item.name && <small>Declared as {item.original_name}</small>}{item.bom_ref && <small>{item.bom_ref}</small>}</th>
              <td>{item.version ?? 'Unknown'}</td>
              <td>{item.ecosystem === 'pypi' ? 'PyPI' : item.ecosystem ?? 'Unknown'}{item.identity_status && identityLabels[item.identity_status] && <small>{identityLabels[item.identity_status]}</small>}</td>
              <td>{item.scope ?? 'Unspecified'}</td><td>{item.purl ? <code>{item.purl}</code> : '—'}</td>
            </tr>
          ))}</tbody>
        </table></div><Pagination page={page} setOffset={setOffset} /></>}
    </section>
  );
}

function Dependencies({ scanId }: { scanId: string }) {
  const { page, error, retry, setOffset } = useInventoryPage<Dependency>(scanId, 'dependencies');
  return (
    <section className="card table-card" aria-labelledby="dependencies-title">
      <h3 id="dependencies-title">Dependency relationships</h3>
      {error ? <p role="alert">{error} <button className="secondary" onClick={retry}>Retry</button></p> :
        !page ? <p role="status">Loading dependencies…</p> :
        !page.total ? <p>No dependency edges were declared.</p> :
        <><div className="table-wrap"><table>
          <thead><tr><th>Source BOM reference</th><th>Relationship</th><th>Target BOM reference</th></tr></thead>
          <tbody>{page.items.map((item) => (
            <tr key={item.id}><td><code>{item.source_bom_ref}</code></td><td>Depends on</td><td><code>{item.target_bom_ref}</code></td></tr>
          ))}</tbody>
        </table></div><Pagination page={page} setOffset={setOffset} /></>}
    </section>
  );
}

export function Inventory({ scan, filename }: { scan: ScanUpload; filename: string }) {
  const { summary } = scan;
  return (
    <section className="inventory" aria-labelledby="inventory-title">
      <div className="inventory-heading">
        <div><h2 id="inventory-title">Scan inventory</h2><p className="filename">{filename} · <code>{scan.scan_id}</code></p></div>
        <span className="scan-status" role="status">{scan.status}</span>
      </div>
      <dl className="metrics">
        <div><dt>Components</dt><dd>{summary.total_components}</dd></div>
        <div><dt>Dependency edges</dt><dd>{summary.total_dependency_edges}</dd></div>
        <div><dt>Direct</dt><dd>{summary.direct_dependency_count ?? 'Unknown'}</dd></div>
        <div><dt>Transitive</dt><dd>{summary.transitive_dependency_count ?? 'Unknown'}</dd></div>
        <div><dt>Missing versions</dt><dd>{summary.components_with_missing_versions}</dd></div>
      </dl>
      <p className="inventory-meta">
        Ecosystems: {Object.entries(summary.ecosystem_distribution).map(([name, count]) => name + ' (' + count + ')').join(', ')}
        {summary.root_bom_ref && <> · Root: <code>{summary.root_bom_ref}</code></>}
      </p>
      {summary.warnings.length > 0 && (
        <aside className="warnings"><h3>Inventory coverage</h3><ul>{summary.warnings.map((warning) => <li key={warning}>{warning}</li>)}</ul></aside>
      )}
      <Vulnerabilities scanId={scan.scan_id} />
      <Components scanId={scan.scan_id} />
      <Dependencies scanId={scan.scan_id} />
    </section>
  );
}
