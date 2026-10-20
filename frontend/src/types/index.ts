export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';
export type AlertStatus = 'new' | 'investigating' | 'closed';
export type InvestigationStatus = 'open' | 'analyzing' | 'verified' | 'closed';
export type FindingType = 'observed_fact' | 'model_prediction' | 'ai_interpretation' | 'verified_conclusion';
export type VerificationStatus = 'verified' | 'unverified' | 'contradicted' | 'needs_review';

export interface HealthResponse {
  status: string;
  project: string;
  version: string;
  timestamp: string;
  database: {
    status: string;
    message: string;
    details: Record<string, any>;
  };
  storage: {
    status: string;
    message: string;
    details: Record<string, any>;
  };
  ai_service: {
    status: string;
    message: string;
    details: Record<string, any>;
  };
  stats: {
    datasets: number;
    models: number;
    alerts: number;
    investigations: number;
  };
}

export interface DatasetItem {
  id: string;
  name: string;
  filename: string;
  file_size_bytes: number;
  row_count: number;
  column_count: number;
  columns: string[];
  data_types: Record<string, string>;
  missing_values: Record<string, number>;
  duplicate_count: number;
  target_column: string | null;
  label_distribution: Record<string, number>;
  status: string;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface DatasetPreviewData {
  dataset_id: string;
  columns: string[];
  preview_rows: Record<string, any>[];
  total_rows: number;
}

export interface AlertSummary {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  protocol: string;
  attack_category: string;
  severity: SeverityLevel;
  confidence: number;
  status: AlertStatus;
}

export interface InvestigationSummary {
  id: string;
  alert_id: string;
  status: InvestigationStatus;
  severity: SeverityLevel;
  summary: string | null;
  created_at: string;
}
