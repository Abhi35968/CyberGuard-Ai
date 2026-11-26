import type { Page } from './api';

export interface ModelMetrics {
  average_precision: number;
  pr_auc: number;
  roc_auc: number;
  precision_at_k: number;
  recall_at_k: number;
  f1: number;
  ndcg_at_k: number | null;
  brier: number | null;
}

export interface ModelInfo {
  version: string | null;
  trained_at: string | null;
  status: 'offline_evaluation' | 'unavailable';
  available: boolean;
  target: string | null;
  validated_epss_version: string | null;
  features: Record<string, string>;
  partitions: Record<string, { rows: number; positive: number; negative: number; start: string | null; end: string | null }>;
  review_budget_per_month: number | null;
  evaluation: Record<string, ModelMetrics | number>;
  feature_importance: Record<string, { feature: string; value: number }[]>;
  deployment_notes: string[];
}

export interface Prediction {
  finding_id: string;
  vulnerability_id: string;
  package_name: string;
  package_version: string;
  status: 'unavailable';
  ranking_score: null;
  model_version: string | null;
  deterministic_risk_score: number | null;
  deterministic_policy_version: string | null;
  reasons: string[];
}

export interface ScanMLSummary extends Page<Prediction> {
  model_available: boolean;
  model_version: string | null;
  reasons: string[];
}
