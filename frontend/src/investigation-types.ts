import type { Trace } from './risk-types';

export type InvestigationStatus = 'pending' | 'running' | 'completed' | 'failed' | 'awaiting_review' | 'approved' | 'rejected' | 'revision_requested';
export type Decision = 'approve' | 'reject' | 'request_revision';

export interface InvestigationSummary {
  id: string;
  finding_id: string;
  retry_of: string | null;
  status: InvestigationStatus;
  created_at: string;
  updated_at: string;
  finished_at: string | null;
  error: string | null;
}

export interface Citation {
  id: string;
  source: string;
  source_url: string;
  record_id: string;
  retrieved_at: string;
  source_timestamp: string | null;
  stale: boolean | null;
  data: Record<string, unknown>;
  supports: string[];
}

export interface Claim {
  id: string;
  text: string;
  evidence_ids: string[];
}

export interface Recommendation {
  id: string;
  action: string;
  title: string;
  target_version: string | null;
  verification: 'advisory_fixed' | 'requires_engineering_validation';
  compatibility: 'unverified';
  validation_steps: string[];
  evidence_ids: string[];
  related_advisories: string[];
}

export interface InvestigationReport {
  asset: {
    context: { application_name: string; criticality: string | null; environment: string | null; internet_exposed: boolean | null };
    package_name: string;
    package_version: string;
    package_ecosystem: string;
    purl: string | null;
    impact: { local: Trace; affected_application_count: number; applications: { application_id: string; application_name: string; path: Trace }[] };
  };
  intelligence: {
    vulnerability_id: string;
    advisory_summary: string | null;
    identifiers: Record<string, string[]>;
    advisory_severity: string | null;
    cvss: { score: number; version: string } | null;
    epss: number | null;
    kev: boolean | null;
    verified_fixed_versions: string[];
    verified_advisory: boolean;
  };
  risk: {
    score: number; priority: string; policy_version: string; explanation: string;
    factors: { key: string; points: number; reason: string }[];
  } | null;
  ml: { available: boolean; version: string | null; status: string };
  confirmed_facts: Claim[];
  interpretations: Claim[];
  recommendations: Recommendation[];
  next_steps: string[];
  evidence: Citation[];
  warnings: string[];
  llm: { status: string; provider: string | null; model: string | null; detail: string };
  generated_at: string;
}

export interface Investigation extends InvestigationSummary {
  request: { notes: string | null; retry_of: string | null };
  steps: { node: string; position: number; status: 'completed' | 'skipped' | 'failed'; result: Record<string, unknown> }[];
  report: InvestigationReport | null;
  review: { decision: Decision; reviewer: string; notes: string | null; reviewed_at: string } | null;
}
