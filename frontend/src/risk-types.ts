import type { Page } from './api';

export type Priority = 'critical' | 'high' | 'medium' | 'low';
export type Sort = 'risk' | 'cvss' | 'epss';

export interface Trace {
  relationship: 'direct' | 'transitive' | 'unknown';
  depth: number | null;
  observed_depth: number | null;
  shortest_path: { component_id: string; bom_ref: string | null; name: string; version: string | null }[];
  path_count: number | null;
  graph_complete: boolean;
  cyclic_path_region: boolean;
  path_count_overflow: boolean;
}

export interface Assessment {
  id: string;
  finding_id: string;
  vulnerability_id: string;
  identifiers: { osv: string[]; cve: string[]; ghsa: string[] };
  package_name: string;
  package_version: string;
  advisory_severity: string | null;
  cvss: { score: number; version: string; severity: string | null; cve: string } | null;
  epss: number | null;
  kev: boolean | null;
  source_listed_fix: boolean;
  context: {
    application_id: string;
    application_name: string;
    criticality: string | null;
    environment: string | null;
    internet_exposed: boolean | null;
  };
  score: number;
  priority: Priority;
  policy_version: string;
  explanation: string;
  missing: string[];
  scored_at: string;
  previously_confirmed: boolean;
  stale_evidence_sources: string[];
  impact: {
    local: Trace;
    affected_application_count: number;
    shared: boolean;
    applications: { application_id: string; application_name: string; scan_id: string; occurrences: number; path: Trace }[];
  };
}

export interface RiskSummary {
  total_findings: number;
  assessed_findings: number;
  priority_counts: Record<Priority, number>;
  kev_findings: number;
  affected_application_count: number | null;
  policy_version: string;
  highest_priority_findings: Assessment[];
}

export interface Factor {
  key: string;
  value: unknown;
  normalized: number;
  weight: number;
  points: number;
  missing: boolean;
  reason: string;
  evidence_ids: string[];
}

export interface AssessmentDetail extends Assessment {
  policy: Record<string, unknown>;
  factors: Factor[];
}

export interface AssessmentHistory extends Page<AssessmentDetail> {
  current_assessment_id: string | null;
}
