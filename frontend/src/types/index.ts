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

export interface DomainLookupRequest {
  url?: string;
  domain?: string;
  request_id?: string;
  investigation_id?: string;
  bypass_cache?: boolean;
  analyst_notes?: string;
}

export type SafeBrowsingResultState =
  | 'THREAT_MATCH_FOUND'
  | 'NO_KNOWN_THREAT_MATCH'
  | 'BAD_REQUEST'
  | 'INVALID_API_REQUEST'
  | 'AUTHENTICATION_OR_AUTHORIZATION_ERROR'
  | 'RATE_LIMITED'
  | 'BAD_GATEWAY'
  | 'SERVICE_UNAVAILABLE'
  | 'GATEWAY_TIMEOUT'
  | 'CONNECTION_TIMEOUT'
  | 'PROVIDER_UNAVAILABLE'
  | 'INVALID_URL'
  | 'CONFIGURATION_ERROR'
  | 'KNOWN_THREAT'
  | 'NO_MATCH_FOUND'
  | 'UNKNOWN'
  | 'API_KEY_NOT_CONFIGURED';

export interface DomainReputationResponse {
  id?: string;
  lookup_id?: string | null;
  url: string;
  domain: string;
  normalized_domain: string;
  provider: string;
  result_state: SafeBrowsingResultState;
  is_threat: boolean;
  threat_types: string[];
  matched_urls: string[];
  message?: string;
  cache_duration?: string;
  trust_score?: number | null;
  risk_level?: 'low_risk' | 'medium_risk' | 'high_risk' | 'unknown';
  is_cached: boolean;
  freshness_state: string;
  positive_factors?: string[];
  negative_factors?: string[];
  whois_info?: Record<string, any>;
  ssl_info?: Record<string, any>;
  hosting_info?: Record<string, any>;
  review_summary?: Record<string, any>;
  provider_scan_timestamp?: string;
  retrieved_at: string;
  last_checked?: string;
  investigation_id?: string;
  analyst_notes?: string;
  content_hash?: string;
  evidence_uid?: string;
  audit_record_digest?: string;
  provider_raw_digest?: string;
  verification_status?: string;
  http_status?: number | null;
  last_error?: string | null;
}

export interface ProviderStatusResponse {
  provider_name: string;
  status: string;
  masked_api_key: string;
  base_url: string;
  endpoint?: string;
  cache_ttl_hours: number;
  total_cached_records: number;
  last_check_status?: string;
  last_check_timestamp?: string;
  test_urls?: Record<string, string>;
  credentials_configured?: boolean;
  connectivity_tested?: boolean;
  last_request_status?: string;
  last_successful_check?: string | null;
  last_error_message?: string | null;
  last_error_timestamp?: string | null;
}

export interface DomainHistoryResponse {
  items: DomainReputationResponse[];
  total_count: number;
}
