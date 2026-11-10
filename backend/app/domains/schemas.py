from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

# Documented Forensic Result States for Google Safe Browsing URL Threat Intelligence
STATE_THREAT_MATCH_FOUND = "THREAT_MATCH_FOUND"
STATE_NO_KNOWN_THREAT_MATCH = "NO_KNOWN_THREAT_MATCH"
STATE_BAD_REQUEST = "BAD_REQUEST"
STATE_INVALID_API_REQUEST = "INVALID_API_REQUEST"
STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR = "AUTHENTICATION_OR_AUTHORIZATION_ERROR"
STATE_RATE_LIMITED = "RATE_LIMITED"
STATE_BAD_GATEWAY = "BAD_GATEWAY"
STATE_SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
STATE_GATEWAY_TIMEOUT = "GATEWAY_TIMEOUT"
STATE_CONNECTION_TIMEOUT = "CONNECTION_TIMEOUT"
STATE_INVALID_URL = "INVALID_URL"
STATE_CONFIGURATION_ERROR = "CONFIGURATION_ERROR"
STATE_PROVIDER_UNAVAILABLE = "PROVIDER_UNAVAILABLE"

# Backward compatibility aliases
RESULT_STATE_KNOWN_THREAT = STATE_THREAT_MATCH_FOUND
RESULT_STATE_NO_MATCH_FOUND = STATE_NO_KNOWN_THREAT_MATCH
RESULT_STATE_PROVIDER_UNAVAILABLE = STATE_PROVIDER_UNAVAILABLE
RESULT_STATE_API_KEY_NOT_CONFIGURED = STATE_CONFIGURATION_ERROR
RESULT_STATE_UNKNOWN = "UNKNOWN"


class DomainLookupRequest(BaseModel):
    url: Optional[str] = Field(None, description="Target URL to investigate (e.g., https://example.com/login)")
    domain: Optional[str] = Field(None, description="Target domain name (e.g. example.com)")
    target_url: Optional[str] = Field(None, description="Alternative alias for target URL")
    raw_input: Optional[str] = Field(None, description="Alternative alias for raw input")
    target: Optional[str] = Field(None, description="Alternative alias for target")
    request_id: Optional[str] = Field(None, description="Client-generated identifier used to reject stale lookup responses")
    investigation_id: Optional[str] = Field(None, description="Optional investigation ID to associate with this reputation record")
    bypass_cache: bool = Field(False, description="Whether to bypass local cache and query provider directly")
    analyst_notes: Optional[str] = Field(None, description="Optional notes from the forensic investigator")
    protected_brands: Optional[List[str]] = Field(None, description="Optional list of protected brands/domains to check for impersonation")
    include_content_analysis: bool = Field(True, description="Whether to safely retrieve public page metadata")

    def get_target(self) -> Optional[str]:
        for candidate in (self.url, self.domain, self.target_url, self.raw_input, self.target):
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        return None


class DomainReputationResponse(BaseModel):
    id: Optional[str] = None
    lookup_id: Optional[str] = None
    url: str = Field(..., description="The URL or normalized target inspected")
    domain: str = Field(..., description="Extracted domain/host")
    normalized_domain: str
    provider: str = "google_safe_browsing_v5"
    result_state: str = Field(
        STATE_NO_KNOWN_THREAT_MATCH,
        description="One of: THREAT_MATCH_FOUND, NO_KNOWN_THREAT_MATCH, PROVIDER_UNAVAILABLE, INVALID_URL, CONFIGURATION_ERROR"
    )
    is_threat: bool = False
    threat_types: List[str] = Field(default_factory=list, description="Threat categories (e.g., MALWARE, SOCIAL_ENGINEERING, UNWANTED_SOFTWARE)")
    matched_urls: List[str] = Field(default_factory=list, description="Specific matched URLs returned by Google Safe Browsing")
    message: str = ""
    cache_duration: str = "300s"
    is_cached: bool = False
    freshness_state: str = "live_query"  # live_query, cached, offline_cache, unavailable, invalid_input
    retrieved_at: datetime
    last_checked: Optional[datetime] = None
    investigation_id: Optional[str] = None
    analyst_notes: Optional[str] = None
    content_hash: Optional[str] = None
    evidence_uid: Optional[str] = None

    # Evidence Integrity Separations
    audit_record_digest: Optional[str] = Field(None, description="SHA-256 hash of the complete local audit record envelope")
    provider_raw_digest: Optional[str] = Field(None, description="SHA-256 hash of the raw response payload returned by the provider")
    verification_status: str = Field("VERIFIED", description="Cryptographic envelope verification result: VERIFIED, TAMPER_DETECTED, or UNVERIFIED")
    http_status: Optional[int] = Field(None, description="HTTP response status code from upstream provider")
    last_error: Optional[str] = Field(None, description="Sanitized upstream provider error message if check failed")

    # Backward compatibility helpers (for existing UI / tests that check trust_score or risk_level)
    trust_score: Optional[int] = None
    risk_level: str = "unknown"
    outcome_state: Optional[str] = Field(None, description="Unified outcome: KNOWN_THREAT, SUSPICIOUS_INDICATORS, NO_KNOWN_THREAT_MATCH, INCONCLUSIVE")
    risk_score: Optional[int] = Field(None, description="Unified risk score from 0 to 100")
    positive_factors: List[str] = Field(default_factory=list)
    negative_factors: List[str] = Field(default_factory=list)
    whois_info: Dict[str, Any] = Field(default_factory=dict)
    ssl_info: Dict[str, Any] = Field(default_factory=dict)
    hosting_info: Dict[str, Any] = Field(default_factory=dict)
    review_summary: Dict[str, Any] = Field(default_factory=dict)
    impersonation_info: Dict[str, Any] = Field(default_factory=dict)
    domain_intelligence_info: Dict[str, Any] = Field(default_factory=dict)
    content_analysis_info: Dict[str, Any] = Field(default_factory=dict)
    contributing_observations: List[Dict[str, Any]] = Field(default_factory=list)
    provider_scan_timestamp: Optional[datetime] = None


class ProviderStatusResponse(BaseModel):
    provider_name: str = "google_safe_browsing_v5"
    status: str  # configured, unconfigured, connection_successful, connection_failed, connection_timeout

    # Separated Provider Connectivity Semantics
    credentials_configured: bool = False
    connectivity_tested: bool = False
    last_request_status: str = "UNTESTED"  # UNTESTED, SUCCESS, TIMEOUT, AUTH_ERROR, QUOTA_EXCEEDED, CONNECTION_FAILED
    last_successful_check: Optional[datetime] = None
    last_error_message: Optional[str] = None
    last_error_timestamp: Optional[datetime] = None

    masked_api_key: str
    base_url: str
    endpoint: str = "https://safebrowsing.googleapis.com/v5/urls:search"
    cache_ttl_hours: int = 24
    total_cached_records: int = 0
    last_check_status: Optional[str] = None
    last_check_timestamp: Optional[datetime] = None
    test_urls: Dict[str, str] = Field(default_factory=dict)


class SafeBrowsingLookupRequest(BaseModel):
    url: str = Field(..., description="Target URL to check against Google Safe Browsing API v5")


class SafeBrowsingResponse(BaseModel):
    is_safe: Optional[bool] = None
    result_state: str = STATE_NO_KNOWN_THREAT_MATCH
    threat_count: int
    threats: List[Dict[str, Any]] = Field(default_factory=list)
    threat_types: List[str] = Field(default_factory=list)
    cache_duration: str = "300s"
    checked_urls: List[str] = Field(default_factory=list)
    provider: str = "google_safe_browsing_v5"
    retrieved_at: str


class DomainHistoryResponse(BaseModel):
    items: List[DomainReputationResponse]
    total_count: int
