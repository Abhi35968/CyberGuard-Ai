export type MonitoringStatus = 'pending' | 'running' | 'completed' | 'partial' | 'failed';

export interface MonitoringRun {
  id: string;
  scan_id: string | null;
  baseline_run_id: string | null;
  status: MonitoringStatus;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  components_checked: number;
  components_skipped: number;
  successful_lookups: number;
  failed_lookups: number;
  findings_observed: number;
  changes_detected: number;
  source_failures: Record<string, string[]>;
  warnings: string[];
  error: string | null;
  assessment_complete: boolean;
}

export interface MonitoringUpdate {
  enabled: boolean;
  interval_minutes: number;
  risk_threshold: number;
}

export interface MonitoringSettings extends MonitoringUpdate {
  eligible: boolean;
  last_successful_at: string | null;
  next_at: string | null;
  latest_status: MonitoringStatus | null;
  latest_run: MonitoringRun | null;
}

export interface MonitoringAlert {
  id: string;
  event_type: string;
  run_id: string;
  advisory_id: string;
  package_name: string;
  ecosystem: string | null;
  installed_version: string | null;
  priority: string;
  previous_value: unknown;
  current_value: unknown;
  explanation: string;
  recommended_action: string;
  created_at: string;
  acknowledged_at: string | null;
  evidence: { id: string; source: string; external_id: string; url: string; retrieved_at: string }[];
}
