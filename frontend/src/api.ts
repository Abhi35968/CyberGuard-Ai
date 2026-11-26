import type { Assessment, AssessmentHistory, RiskSummary, Sort } from './risk-types';
import type { ModelInfo, ScanMLSummary } from './ml-types';
import type { Decision, Investigation, InvestigationSummary } from './investigation-types';
import type { MonitoringAlert, MonitoringRun, MonitoringSettings, MonitoringUpdate } from './monitoring-types';

export interface ApplicationInput {
  name: string;
  description: string | null;
  criticality: string;
  environment: string;
  internet_exposed: boolean;
}

export interface Application extends ApplicationInput {
  id: string;
}

export interface Summary {
  total_components: number;
  total_dependency_edges: number;
  direct_dependency_count: number | null;
  transitive_dependency_count: number | null;
  components_with_missing_versions: number;
  ecosystem_distribution: Record<string, number>;
  root_bom_ref: string | null;
  has_cycles: boolean;
  warnings: string[];
}

export interface ScanUpload {
  scan_id: string;
  status: string;
  summary: Summary;
}

export interface ScanEntry {
  id: string;
  status: string;
  original_filename: string;
  created_at: string;
}

export interface VulnerabilitySummary {
  status: 'not_started' | 'running' | 'completed' | 'partial' | 'unavailable' | 'failed';
  analysis_timestamp: string | null;
  components_analyzed: number;
  components_skipped: number;
  component_outcomes: Record<string, number>;
  vulnerabilities_detected: number | null;
  findings_detected: number | null;
  severity_counts: Record<string, number> | null;
  kev_count: number | null;
  enrichment_coverage: {
    cve_count: number;
    available: Record<string, number>;
    vulnerabilities_without_cve: number;
    incomplete: boolean;
  };
  source_failures: Record<string, string[]>;
}

export interface Finding {
  id: string;
  vulnerability_id: string;
  identifiers: { osv: string[]; cve: string[]; ghsa: string[] };
  package_name: string;
  package_ecosystem: string;
  package_version: string;
  match_status: string;
  severity: string | null;
  kev: boolean | null;
  epss: number | null;
}

export interface FindingDetail extends Finding {
  purl?: string | null;
  summary: string | null;
  details: string | null;
  fixed_versions: string[];
  affected_ranges: Record<string, unknown>[];
  evidence: {
    id: string;
    source: string;
    url: string;
    retrieved_at: string;
    source_timestamp: string | null;
    freshness: 'fresh' | 'stale';
    payload: Record<string, unknown>;
  }[];
}

export interface Component {
  id: string;
  name: string;
  original_name?: string | null;
  identity_status?: string;
  version: string | null;
  ecosystem: string | null;
  scope: string | null;
  purl: string | null;
  bom_ref: string | null;
}

export interface Dependency {
  id: string;
  source_bom_ref: string;
  target_bom_ref: string;
  relationship: string;
}

export interface Page<Item> {
  items: Item[];
  total: number;
  offset: number;
  limit: number;
}

function errorDetail(detail: unknown): string | undefined {
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail.map((item) => {
      const field = Array.isArray(item.loc) ? item.loc.slice(1).join('.') : '';
      return field ? field + ': ' + item.msg : item.msg;
    }).join(' ');
  }
}

export async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch('/api/v1' + path, options);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(errorDetail(body?.detail) || 'Request failed (HTTP ' + response.status + ').');
  }
  return response.json() as Promise<T>;
}

export function listApplications(signal?: AbortSignal) {
  return request<Application[]>('/applications', { signal });
}

export function createApplication(input: ApplicationInput) {
  return request<Application>('/applications', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(input),
  });
}

export function uploadSbom(applicationId: string, file: File) {
  const body = new FormData();
  body.set('file', file);
  return request<ScanUpload>('/scans/upload/' + applicationId, { method: 'POST', body });
}

export function listScans(applicationId: string, offset: number, signal?: AbortSignal) {
  return request<Page<ScanEntry>>('/applications/' + applicationId + '/scans?offset=' + offset, { signal });
}

export function getInventorySummary(scanId: string) {
  return request<Summary>('/scans/' + scanId + '/summary');
}

export function startAnalysis(scanId: string) {
  return request<VulnerabilitySummary>('/scans/' + scanId + '/analyze', { method: 'POST' });
}

export function getVulnerabilitySummary(scanId: string, signal: AbortSignal) {
  return request<VulnerabilitySummary>('/scans/' + scanId + '/vulnerability-summary', { signal });
}

export type EcosystemFilter = '' | 'npm' | 'pypi';

export function getFindings(scanId: string, offset: number, signal: AbortSignal, ecosystem: EcosystemFilter = '') {
  const filter = ecosystem ? '&ecosystem=' + ecosystem : '';
  return request<Page<Finding>>('/scans/' + scanId + '/findings?offset=' + offset + '&limit=20' + filter, { signal });
}

export function getFinding(findingId: string, signal: AbortSignal) {
  return request<FindingDetail>('/findings/' + findingId, { signal });
}

export function getRiskSummary(scanId: string, signal: AbortSignal) {
  return request<RiskSummary>('/scans/' + scanId + '/risk-summary', { signal });
}

export function prioritizeFindings(scanId: string) {
  return request<RiskSummary>('/scans/' + scanId + '/prioritize', { method: 'POST' });
}

export function getPrioritizedFindings(
  scanId: string, options: { offset: number; sort: Sort; direction: 'asc' | 'desc' }, signal: AbortSignal,
) {
  const { offset, sort, direction } = options;
  return request<Page<Assessment>>('/scans/' + scanId + '/prioritized-findings?offset=' + offset + '&limit=20&sort=' + sort + '&direction=' + direction, { signal });
}

export function getAssessmentHistory(findingId: string, offset: number, signal: AbortSignal) {
  return request<AssessmentHistory>('/findings/' + findingId + '/risk-assessment?offset=' + offset, { signal });
}

export function getMlModelInfo(signal: AbortSignal) {
  return request<ModelInfo>('/ml/model-info', { signal });
}

export function getScanMlSummary(scanId: string, offset: number, signal: AbortSignal) {
  return request<ScanMLSummary>('/scans/' + scanId + '/ml-summary?offset=' + offset, { signal });
}

export function startInvestigation(findingId: string, input: { notes?: string; retry_of?: string }) {
  return request<InvestigationSummary>('/findings/' + findingId + '/investigate', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(input),
  });
}

export function getInvestigation(id: string, signal: AbortSignal) {
  return request<Investigation>('/investigations/' + id, { signal });
}

export function getInvestigationHistory(findingId: string, offset: number, signal: AbortSignal) {
  return request<Page<InvestigationSummary>>('/findings/' + findingId + '/investigations?offset=' + offset, { signal });
}

export function recordInvestigationReview(id: string, input: { decision: Decision; reviewer: string; notes?: string }) {
  return request<Investigation>('/investigations/' + id + '/review', {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(input),
  });
}

export function inventoryPage<Item>(scanId: string, resource: 'components' | 'dependencies', offset: number, signal: AbortSignal, ecosystem: EcosystemFilter = '') {
  const filter = ecosystem ? '&ecosystem=' + ecosystem : '';
  return request<Page<Item>>('/scans/' + scanId + '/' + resource + '?offset=' + offset + '&limit=20' + filter, { signal });
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'The request could not be completed.';
}

function monitoringPath(applicationId: string) {
  return '/applications/' + applicationId + '/monitoring';
}

export function getMonitoring(applicationId: string, signal: AbortSignal) {
  return request<MonitoringSettings>(monitoringPath(applicationId), { signal });
}

export function saveMonitoring(applicationId: string, update: MonitoringUpdate) {
  return request<MonitoringSettings>(monitoringPath(applicationId), {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(update),
  });
}

export function requestMonitoringRun(applicationId: string) {
  return request<MonitoringRun>(monitoringPath(applicationId) + '/run', { method: 'POST' });
}

export function getMonitoringRuns(applicationId: string, offset: number, signal: AbortSignal) {
  return request<Page<MonitoringRun>>(monitoringPath(applicationId) + '/runs?limit=10&offset=' + offset, { signal });
}

export function getMonitoringAlerts(applicationId: string, offset: number, signal: AbortSignal) {
  return request<Page<MonitoringAlert>>(monitoringPath(applicationId) + '/alerts?limit=10&offset=' + offset, { signal });
}

export function acknowledgeMonitoringAlert(alertId: string) {
  return request<MonitoringAlert>('/monitoring/alerts/' + alertId + '/acknowledge', { method: 'POST' });
}
