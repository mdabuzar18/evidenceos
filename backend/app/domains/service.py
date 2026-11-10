import json
import logging
import re
import uuid
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import DomainReputationRecord
from app.domains.validator import validate_and_normalize_domain, normalize_url
from app.domains.schemas import (
    DomainReputationResponse,
    STATE_THREAT_MATCH_FOUND,
    STATE_NO_KNOWN_THREAT_MATCH,
    STATE_BAD_REQUEST,
    STATE_INVALID_API_REQUEST,
    STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR,
    STATE_RATE_LIMITED,
    STATE_BAD_GATEWAY,
    STATE_SERVICE_UNAVAILABLE,
    STATE_GATEWAY_TIMEOUT,
    STATE_CONNECTION_TIMEOUT,
    STATE_PROVIDER_UNAVAILABLE,
    STATE_INVALID_URL,
    STATE_CONFIGURATION_ERROR,
    RESULT_STATE_KNOWN_THREAT,
    RESULT_STATE_NO_MATCH_FOUND,
    RESULT_STATE_UNKNOWN,
    RESULT_STATE_PROVIDER_UNAVAILABLE,
    RESULT_STATE_API_KEY_NOT_CONFIGURED,
)
from app.domains.reputation import (
    GoogleSafeBrowsingReputationAdapter,
    ReputationResult,
)
from app.domains.intelligence import (
    DomainIntelligenceEngine,
    DomainIntelligenceReport,
)
from app.domains.impersonation import (
    ImpersonationDetector,
    ImpersonationReport,
)
from app.domains.content_analyzer import (
    SafeContentAnalyzer,
    ContentAnalysisReport,
)
from app.domains.risk_assessment import (
    RiskAssessmentEngine,
    UnifiedRiskAssessment,
    OUTCOME_KNOWN_THREAT,
    OUTCOME_SUSPICIOUS_INDICATORS,
    OUTCOME_NO_KNOWN_THREAT_MATCH,
    OUTCOME_INCONCLUSIVE,
)
from app.domains.safebrowsing import (
    GoogleSafeBrowsingProvider,
    GoogleSafeBrowsingError,
    GoogleSafeBrowsingAuthError,
    GoogleSafeBrowsingBadRequestError,
    GoogleSafeBrowsingQuotaError,
    GoogleSafeBrowsingBadGatewayError,
    GoogleSafeBrowsingServiceUnavailableError,
    GoogleSafeBrowsingTimeoutError,
    GoogleSafeBrowsingGatewayTimeoutError,
    GoogleSafeBrowsingConnectionTimeoutError,
    TEST_URL_MALWARE,
    TEST_URL_PHISHING,
    TEST_URL_UNWANTED,
)
from app.investigation.models import (
    InvestigationEvent,
    EvidenceItemModel,
    compute_payload_hash,
)

logger = logging.getLogger(__name__)


def _duration_seconds(value: Optional[str]) -> float:
    """Parse protobuf Duration values returned by Safe Browsing."""
    match = re.fullmatch(r"(\d+(?:\.\d{1,9})?)s", (value or "").strip())
    if not match:
        raise ValueError("Invalid provider cache duration")
    return float(match.group(1))


def _cache_record_is_valid(record: DomainReputationRecord) -> bool:
    """Do not reuse truncated/corrupt JSON or a payload with a bad digest."""
    try:
        threat_types = json.loads(record.threat_types_json or "[]")
        matched_urls = json.loads(record.matched_urls_json or "[]")
        payload = json.loads(record.raw_response_json or "{}")
        if not isinstance(threat_types, list) or not all(isinstance(x, str) for x in threat_types):
            return False
        if not isinstance(matched_urls, list) or not all(isinstance(x, str) for x in matched_urls):
            return False
        if not isinstance(payload, dict):
            return False
        return bool(record.content_hash) and compute_payload_hash(payload) == record.content_hash
    except (TypeError, ValueError, json.JSONDecodeError):
        return False


class DomainService:
    """
    Central service for URL & Domain Threat Intelligence.
    Integrates Google Safe Browsing API v5 (urls.search), local SQLite persistent caching,
    SHA-256 evidence digests, and multi-agent incident investigation ledgers.
    """
    def __init__(
        self,
        provider: Optional[GoogleSafeBrowsingProvider] = None,
        intelligence_engine: Optional[DomainIntelligenceEngine] = None,
        impersonation_detector: Optional[ImpersonationDetector] = None,
        content_analyzer: Optional[SafeContentAnalyzer] = None,
        risk_engine: Optional[RiskAssessmentEngine] = None,
    ):
        self.provider = provider or GoogleSafeBrowsingProvider()
        self.reputation_adapter = GoogleSafeBrowsingReputationAdapter(self.provider)
        self.intelligence_engine = intelligence_engine or DomainIntelligenceEngine()
        self.impersonation_detector = impersonation_detector or ImpersonationDetector()
        self.content_analyzer = content_analyzer or SafeContentAnalyzer()
        self.risk_engine = risk_engine or RiskAssessmentEngine()

    def get_provider_status(self, db: Session) -> Dict[str, Any]:
        """
        Retrieves current operational status of the Google Safe Browsing intelligence provider.
        Distinguishes credentials configured vs connectivity tested vs last request success vs unavailable.
        Never exposes the raw API key.
        """
        total_cached = db.query(DomainReputationRecord).count()
        status_val = self.provider.get_status()

        cache_ttl = getattr(settings, "GOOGLE_SAFE_BROWSING_CACHE_TTL_HOURS", getattr(settings, "SCAMADVISER_CACHE_TTL_HOURS", 24))
        return {
            "provider_name": "google_safe_browsing_v5",
            "status": status_val,
            "credentials_configured": self.provider.credentials_configured,
            "connectivity_tested": self.provider.connectivity_tested,
            "last_request_status": self.provider.last_request_status,
            "last_successful_check": self.provider.last_successful_check,
            "last_error_message": self.provider.last_error_message,
            "last_error_timestamp": self.provider.last_error_timestamp,
            "masked_api_key": self.provider.get_masked_key(),
            "base_url": self.provider.base_url,
            "endpoint": f"{self.provider.base_url}/urls:search",
            "cache_ttl_hours": cache_ttl,
            "total_cached_records": total_cached,
            "last_check_status": self.provider.last_request_status,
            "last_check_timestamp": self.provider._last_check_time or datetime.now(timezone.utc),
            "test_urls": {
                "malware": TEST_URL_MALWARE,
                "phishing": TEST_URL_PHISHING,
                "unwanted": TEST_URL_UNWANTED,
            },
        }

    def lookup_domain(
        self,
        raw_input: str,
        db: Session,
        bypass_cache: bool = False,
        investigation_id: Optional[str] = None,
        analyst_notes: Optional[str] = None,
        request_id: Optional[str] = None,
        protected_brands: Optional[List[str]] = None,
        include_content_analysis: bool = True,
    ) -> DomainReputationRecord:
        """
        Executes a validated URL/domain threat lookup with persistent caching:
        1. Normalizes input. If invalid, creates and returns an INVALID_URL audit record.
        2. Checks local SQLite cache for fresh record (< TTL hours).
        3. If missed or bypassed, queries official Google Safe Browsing API v5 (urls.search).
        4. If API key unconfigured, records and returns CONFIGURATION_ERROR.
        5. If query times out or fails, records and returns PROVIDER_UNAVAILABLE (NEVER NO_KNOWN_THREAT_MATCH).
        6. Persists result in SQLite cache with distinct SHA-256 digests and returns record.
        """
        lookup_id = request_id or str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        cache_ttl = getattr(settings, "GOOGLE_SAFE_BROWSING_CACHE_TTL_HOURS", getattr(settings, "SCAMADVISER_CACHE_TTL_HOURS", 24))
        ttl_delta = timedelta(hours=cache_ttl)

        # 1. URL Normalization & Validation (handles INVALID_URL)
        try:
            target_url = normalize_url(raw_input)
            normalized_domain = urlsplit(target_url).hostname or ""
        except ValueError as ve:
            invalid_payload = {
                "lookup_id": lookup_id,
                "raw_input": raw_input,
                "result_state": STATE_INVALID_URL,
                "error": str(ve),
                "message": f"Invalid URL input: {str(ve)}",
                "retrieved_at": now.isoformat(),
                "provider": "google_safe_browsing_v5",
                "provider_evidence": {},
                "provider_evidence_hash": None,
                "http_status": 400,
            }
            chash = compute_payload_hash(invalid_payload)

            record = DomainReputationRecord(
                url=raw_input,
                domain=raw_input[:255] if raw_input else "unknown",
                normalized_domain=raw_input[:255] if raw_input else "unknown",
                provider="google_safe_browsing_v5",
                result_state=STATE_INVALID_URL,
                threat_types_json="[]",
                matched_urls_json="[]",
                cache_duration="0s",
                trust_score=None,
                risk_level="unknown",
                is_cached=False,
                freshness_state="invalid_input",
                positive_factors_json="[]",
                negative_factors_json="[]",
                whois_info_json="{}",
                ssl_info_json="{}",
                hosting_info_json="{}",
                review_summary_json="{}",
                raw_response_json=json.dumps(invalid_payload),
                retrieved_at=now,
                investigation_id=investigation_id,
                analyst_notes=analyst_notes or f"Validation failed: {str(ve)}",
                content_hash=chash,
            )
            db.add(record)
            db.commit()
            db.refresh(record)
            return record

        # 2. Check local persistent SQLite cache
        cached_record = (
            db.query(DomainReputationRecord)
            .filter(
                DomainReputationRecord.normalized_domain == normalized_domain,
                DomainReputationRecord.url == target_url,
                DomainReputationRecord.provider == "google_safe_browsing_v5",
            )
            .order_by(DomainReputationRecord.retrieved_at.desc())
            .first()
        )
        if cached_record and not _cache_record_is_valid(cached_record):
            logger.warning("Ignoring malformed or digest-invalid cached Safe Browsing record %s", cached_record.id)
            cached_record = None

        if not bypass_cache and cached_record and cached_record.retrieved_at:
            rec_time = cached_record.retrieved_at
            if rec_time.tzinfo is None:
                rec_time = rec_time.replace(tzinfo=timezone.utc)
            try:
                provider_ttl = _duration_seconds(cached_record.cache_duration)
            except ValueError:
                provider_ttl = 0
            if (now - rec_time) < min(ttl_delta, timedelta(seconds=provider_ttl)) and cached_record.result_state in (
                STATE_THREAT_MATCH_FOUND, STATE_NO_KNOWN_THREAT_MATCH,
                RESULT_STATE_KNOWN_THREAT, RESULT_STATE_NO_MATCH_FOUND,
            ):
                cached_record.is_cached = True
                cached_record.freshness_state = "cached"
                return cached_record

        # 3. Check if API key is configured
        if not self.provider.api_key or not self.provider.api_key.strip():
            empty_payload = {
                "lookup_id": lookup_id,
                "url": target_url,
                "domain": normalized_domain,
                "result_state": STATE_CONFIGURATION_ERROR,
                "message": "Google Safe Browsing API key not configured in backend/.env; live lookups unavailable.",
                "provider": "google_safe_browsing_v5",
                "provider_evidence": {},
                "provider_evidence_hash": None,
                "http_status": None,
            }
            chash = compute_payload_hash(empty_payload)

            record = DomainReputationRecord(
                url=target_url,
                domain=normalized_domain,
                normalized_domain=normalized_domain,
                provider="google_safe_browsing_v5",
                result_state=STATE_CONFIGURATION_ERROR,
                threat_types_json="[]",
                matched_urls_json="[]",
                cache_duration="0s",
                trust_score=None,
                risk_level="unknown",
                is_cached=False,
                freshness_state="unavailable",
                positive_factors_json="[]",
                negative_factors_json="[]",
                whois_info_json="{}",
                ssl_info_json="{}",
                hosting_info_json="{}",
                review_summary_json="{}",
                raw_response_json=json.dumps(empty_payload),
                retrieved_at=now,
                investigation_id=investigation_id,
                analyst_notes=analyst_notes or "Google Safe Browsing API key unconfigured in environment.",
                content_hash=chash,
            )
            db.add(record)
            db.commit()
            db.refresh(record)
            return record

        # 4. Multi-Source Intelligence Collection
        logger.info(
            "[DIAGNOSTIC E] Before provider invocation: target_url=%r, provider_req_id=%s",
            target_url,
            lookup_id,
        )
        # 4a. Impersonation & Homoglyph Analysis
        impersonation_report = self.impersonation_detector.analyze(target_url, custom_brands=protected_brands)

        # 4b. Domain Intelligence Collection (RDAP, DNS, TLS, Redirects)
        intelligence_report = self.intelligence_engine.collect_all(target_url)

        # 4c. Safe Content Analysis (SSRF checked, passive metadata)
        content_report = None
        if include_content_analysis:
            final_redir = intelligence_report.redirects.final_url if intelligence_report and intelligence_report.redirects else None
            content_report = self.content_analyzer.analyze(target_url, final_url=final_redir)

        try:
            res = self.provider.search_urls(target_url)
            threats = res.get("threats", [])
            if not isinstance(threats, list):
                raise GoogleSafeBrowsingError("Google Safe Browsing returned malformed threat data.", status_code=502)
            threat_types = res.get("threat_types", [])
            matched_urls = [t.get("url") for t in threats if isinstance(t, dict) and t.get("url")]
            is_threat = bool(threats)

            # Build standardized ReputationResult
            rep_result = ReputationResult(
                provider="google_safe_browsing_v5",
                target_url=target_url,
                domain=normalized_domain,
                request_id=lookup_id,
                retrieved_at=now.isoformat(),
                query_type="LIVE_QUERY",
                cache_status="MISS" if not bypass_cache else "BYPASS",
                status="THREAT_MATCH" if is_threat else "NO_THREAT_MATCH",
                is_threat=is_threat,
                threat_types=threat_types,
                matched_urls=matched_urls,
                cache_duration=res.get("cache_duration", "300s"),
                http_status=res.get("http_status", 200),
                raw_evidence=res.get("raw_response", {}),
            )

            # Run unified risk assessment
            assessment = self.risk_engine.evaluate(
                target_url=target_url,
                domain=normalized_domain,
                request_id=lookup_id,
                reputation=rep_result,
                intelligence=intelligence_report,
                impersonation=impersonation_report,
                content=content_report,
            )

            if threats:
                result_state = STATE_THREAT_MATCH_FOUND
                risk_level = "high_risk"
                msg = f"Threat match found by Google Safe Browsing: {', '.join(threat_types)}"
                neg_factors = [f"Threat Category: {tt}" for tt in threat_types]
                pos_factors = []
            elif assessment.outcome_state == OUTCOME_SUSPICIOUS_INDICATORS:
                result_state = OUTCOME_SUSPICIOUS_INDICATORS
                risk_level = assessment.risk_level
                msg = f"Suspicious Indicators: {assessment.summary_message}"
                pos_factors = [obs.description for obs in assessment.contributing_observations if obs.severity == "info"]
                neg_factors = [obs.description for obs in assessment.contributing_observations if obs.severity in ("critical", "high", "medium")]
            else:
                result_state = STATE_NO_KNOWN_THREAT_MATCH
                risk_level = "unknown"
                msg = "No known threat match returned by Google Safe Browsing. Note: Absence of a threat match does not guarantee a URL is safe."
                pos_factors = [obs.description for obs in assessment.contributing_observations if obs.severity == "info"]
                neg_factors = [obs.description for obs in assessment.contributing_observations if obs.severity in ("critical", "high", "medium")]

            cache_duration = res.get("cache_duration", "300s")
            raw_provider_resp = res.get("raw_response", {})
            provider_raw_hash = compute_payload_hash(raw_provider_resp)

            whois_json = json.dumps(intelligence_report.rdap.model_dump())
            ssl_json = json.dumps(intelligence_report.tls.model_dump())
            hosting_json = json.dumps({
                "dns": intelligence_report.dns.model_dump(),
                "redirects": intelligence_report.redirects.model_dump(),
            })
            review_json = json.dumps({
                "impersonation": impersonation_report.model_dump(),
                "content": content_report.model_dump() if content_report else {},
            })

            raw_payload = {
                "lookup_id": lookup_id,
                "url": target_url,
                "domain": normalized_domain,
                "result_state": result_state,
                "outcome_state": assessment.outcome_state,
                "risk_score": assessment.risk_score,
                "category_scores": assessment.category_scores,
                "factors_increasing_risk": assessment.factors_increasing_risk,
                "factors_reducing_risk": assessment.factors_reducing_risk,
                "unresolved_information": assessment.unresolved_information,
                "threat_types": threat_types,
                "matched_urls": matched_urls,
                "message": msg,
                "cache_duration": cache_duration,
                "provider": "google_safe_browsing_v5",
                "retrieved_at": now.isoformat(),
                "http_status": res.get("http_status", 200),
                "provider_evidence": raw_provider_resp,
                "provider_evidence_hash": provider_raw_hash,
                "observations": [obs.model_dump() for obs in assessment.contributing_observations],
                "impersonation": impersonation_report.model_dump(),
                "intelligence": intelligence_report.model_dump(),
                "content": content_report.model_dump() if content_report else {},
            }
            chash = compute_payload_hash(raw_payload)

            record = DomainReputationRecord(
                url=target_url,
                domain=normalized_domain,
                normalized_domain=normalized_domain,
                provider="google_safe_browsing_v5",
                result_state=result_state,
                threat_types_json=json.dumps(threat_types),
                matched_urls_json=json.dumps(matched_urls),
                cache_duration=cache_duration,
                trust_score=None,
                risk_level=risk_level,
                is_cached=False,
                freshness_state="live_query",
                positive_factors_json=json.dumps(pos_factors),
                negative_factors_json=json.dumps(neg_factors),
                whois_info_json=whois_json,
                ssl_info_json=ssl_json,
                hosting_info_json=hosting_json,
                review_summary_json=review_json,
                raw_response_json=json.dumps(raw_payload),
                retrieved_at=now,
                investigation_id=investigation_id,
                analyst_notes=analyst_notes,
                content_hash=chash,
            )
            db.add(record)
            db.commit()
            db.refresh(record)
            return record

        except (
            GoogleSafeBrowsingQuotaError,
            GoogleSafeBrowsingTimeoutError,
            GoogleSafeBrowsingAuthError,
            GoogleSafeBrowsingBadRequestError,
            GoogleSafeBrowsingBadGatewayError,
            GoogleSafeBrowsingServiceUnavailableError,
            GoogleSafeBrowsingError,
        ) as e:
            logger.warning("Google Safe Browsing query failed: %s", str(e))
            raw_code = getattr(e, "status_code", None)

            # Precise Section 3 status classification:
            if isinstance(e, GoogleSafeBrowsingBadRequestError) or raw_code == 400:
                err_state = STATE_BAD_REQUEST
                status_code = 400
                display_msg = f"HTTP 400 Bad Request: {str(e)}"
            elif isinstance(e, GoogleSafeBrowsingAuthError) or raw_code in (401, 403):
                err_state = STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR
                status_code = raw_code or 403
                display_msg = f"HTTP {status_code} Access Denied: {str(e)}"
            elif isinstance(e, GoogleSafeBrowsingQuotaError) or raw_code == 429:
                err_state = STATE_RATE_LIMITED
                status_code = 429
                display_msg = f"HTTP 429 Rate Limited: {str(e)}"
            elif isinstance(e, GoogleSafeBrowsingBadGatewayError) or raw_code == 502:
                err_state = STATE_BAD_GATEWAY
                status_code = 502
                display_msg = f"HTTP 502 Bad Gateway: {str(e)}"
            elif isinstance(e, GoogleSafeBrowsingServiceUnavailableError) or raw_code == 503:
                err_state = STATE_SERVICE_UNAVAILABLE
                status_code = 503
                display_msg = f"HTTP 503 Service Unavailable: {str(e)}"
            elif isinstance(e, GoogleSafeBrowsingConnectionTimeoutError) or (
                "connection" in str(e).lower() and "timed out" in str(e).lower()
            ):
                err_state = STATE_CONNECTION_TIMEOUT
                status_code = 504
                display_msg = f"Connection Timeout: {str(e)}"
            elif isinstance(e, (GoogleSafeBrowsingGatewayTimeoutError, GoogleSafeBrowsingTimeoutError)) or raw_code == 504:
                err_state = STATE_GATEWAY_TIMEOUT
                status_code = 504
                display_msg = f"HTTP 504 Gateway Timeout: {str(e)}"
            else:
                err_state = STATE_PROVIDER_UNAVAILABLE
                status_code = raw_code or 502
                display_msg = f"Provider unavailable: {str(e)}"

            rep_result = ReputationResult(
                provider="google_safe_browsing_v5",
                target_url=target_url,
                domain=normalized_domain,
                request_id=lookup_id,
                retrieved_at=now.isoformat(),
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="ERROR",
                is_threat=False,
                threat_types=[],
                matched_urls=[],
                http_status=status_code,
                error_message=str(e),
                raw_evidence={"error": str(e), "type": type(e).__name__},
            )
            assessment = self.risk_engine.evaluate(
                target_url=target_url,
                domain=normalized_domain,
                request_id=lookup_id,
                reputation=rep_result,
                intelligence=intelligence_report,
                impersonation=impersonation_report,
                content=content_report,
            )

            whois_json = json.dumps(intelligence_report.rdap.model_dump())
            ssl_json = json.dumps(intelligence_report.tls.model_dump())
            hosting_json = json.dumps({
                "dns": intelligence_report.dns.model_dump(),
                "redirects": intelligence_report.redirects.model_dump(),
            })
            review_json = json.dumps({
                "impersonation": impersonation_report.model_dump(),
                "content": content_report.model_dump() if content_report else {},
            })

            err_payload = {
                "lookup_id": lookup_id,
                "url": target_url,
                "domain": normalized_domain,
                "result_state": err_state,
                "outcome_state": assessment.outcome_state,
                "risk_score": assessment.risk_score,
                "category_scores": assessment.category_scores,
                "factors_increasing_risk": assessment.factors_increasing_risk,
                "factors_reducing_risk": assessment.factors_reducing_risk,
                "unresolved_information": assessment.unresolved_information,
                "error_type": type(e).__name__,
                "http_status": status_code,
                "message": display_msg,
                "provider": "google_safe_browsing_v5",
                "retrieved_at": now.isoformat(),
                "provider_evidence": {},
                "provider_evidence_hash": None,
                "last_error": str(e),
                "observations": [obs.model_dump() for obs in assessment.contributing_observations],
                "impersonation": impersonation_report.model_dump(),
                "intelligence": intelligence_report.model_dump(),
                "content": content_report.model_dump() if content_report else {},
            }
            chash = compute_payload_hash(err_payload)

            record = DomainReputationRecord(
                url=target_url,
                domain=normalized_domain,
                normalized_domain=normalized_domain,
                provider="google_safe_browsing_v5",
                result_state=err_state,
                threat_types_json="[]",
                matched_urls_json="[]",
                cache_duration="0s",
                trust_score=None,
                risk_level="unknown",
                is_cached=False,
                freshness_state="unavailable",
                positive_factors_json="[]",
                negative_factors_json="[]",
                whois_info_json=whois_json,
                ssl_info_json=ssl_json,
                hosting_info_json=hosting_json,
                review_summary_json=review_json,
                raw_response_json=json.dumps(err_payload),
                retrieved_at=now,
                investigation_id=investigation_id,
                analyst_notes=analyst_notes or f"Provider request failed: {str(e)}",
                content_hash=chash,
            )
            db.add(record)
            db.commit()
            db.refresh(record)
            return record

    @staticmethod
    def extract_domain_from_event(event: InvestigationEvent) -> Optional[str]:
        """
        Inspects actual event telemetry for observable domain/URL indicators:
        - DNS query names, Hostnames, TLS SNI, or explicit URL/domain fields.
        FORENSIC PRINCIPLE:
        - Never automatically converts IP addresses into domains.
        - Never assumes a hostname exists when telemetry only contains IP addresses.
        - Returns None if no valid domain string is present.
        """
        raw = event.raw_features or {}
        candidate_keys = [
            "URL", "url",
            "Domain", "domain",
            "Hostname", "hostname",
            "DNS Query", "dns_query", "query",
            "SNI", "sni", "tls_sni",
            "Host", "host",
            "target_domain",
        ]

        for k in candidate_keys:
            val = raw.get(k)
            if val and isinstance(val, str) and val.strip():
                cand = val.strip()
                try:
                    norm = validate_and_normalize_domain(cand)
                    return norm
                except ValueError:
                    continue

        return None

    @staticmethod
    def extract_url_from_event(event: InvestigationEvent) -> Optional[str]:
        """Return a canonical URL from observable telemetry, preserving path/query."""
        raw = event.raw_features or {}
        candidate_keys = (
            "URL", "url", "Domain", "domain", "Hostname", "hostname",
            "DNS Query", "dns_query", "query", "SNI", "sni", "tls_sni",
            "Host", "host", "target_domain",
        )
        for key in candidate_keys:
            value = raw.get(key)
            if isinstance(value, str) and value.strip():
                try:
                    return normalize_url(value)
                except ValueError:
                    continue
        return None

    def create_evidence_item_for_event(
        self,
        event: InvestigationEvent,
        db_session: Session,
        hypothesis_uid: Optional[str] = None,
    ) -> EvidenceItemModel:
        """
        Builds a structured EvidenceItemModel for an event's URL/domain threat intelligence.
        If no domain is present in event telemetry, explicitly records:
        "Domain reputation unavailable: no observable domain information was present in the event telemetry."
        """
        observed_url = self.extract_url_from_event(event)
        now_str = datetime.now(timezone.utc).isoformat()

        if not observed_url:
            empty_payload = {
                "status": "unavailable",
                "result_state": RESULT_STATE_UNKNOWN,
                "message": "Domain reputation unavailable: no observable domain information was present in the event telemetry.",
                "event_id": event.event_id,
                "provider": "google_safe_browsing_v5",
            }
            return EvidenceItemModel(
                evidence_uid="",
                event_id=event.event_id,
                source_type="external_domain_reputation",
                observed_fact="Domain reputation unavailable: no observable domain information was present in the event telemetry.",
                timestamp=now_str,
                hypothesis_association=hypothesis_uid,
                relation_type="neutral",
                provenance="EVIDENCEOS Telemetry Inspector (no observable FQDN/DNS/SNI)",
                verification_status="unverified",
                raw_payload=empty_payload,
                content_hash=compute_payload_hash(empty_payload),
                is_authenticated=False,
                retrieval_timestamp=now_str,
            )

        # Lookup domain threat status via Google Safe Browsing v5
        record = self.lookup_domain(
            raw_input=observed_url,
            db=db_session,
            investigation_id=None,
        )

        threat_types = json.loads(record.threat_types_json or "[]")
        matched_urls = json.loads(record.matched_urls_json or "[]")

        if record.result_state == RESULT_STATE_KNOWN_THREAT:
            fact_text = (
                f"Google Safe Browsing Threat Intelligence for '{observed_url}': "
                f"KNOWN_THREAT detected categories [{', '.join(threat_types)}]. "
                f"Matched URLs: {matched_urls}. (Forensic rule: Corroborates threat indicators; does not alone confirm intrusion)."
            )
            relation = "supporting" if hypothesis_uid == "HYP-001" else "neutral"
            v_status = "verified"
        elif record.result_state == RESULT_STATE_NO_MATCH_FOUND:
            fact_text = (
                f"Google Safe Browsing Threat Intelligence for '{observed_url}': "
                "No known threat match returned by Google Safe Browsing. "
                "(Forensic rule: Absence of threat match does NOT prove safety)."
            )
            relation = "neutral"
            v_status = "verified"
        else:
            fact_text = (
                f"Google Safe Browsing Threat Intelligence for '{observed_url}': "
                f"Status = {record.result_state} (Provider scan state: {record.freshness_state})."
            )
            relation = "neutral"
            v_status = "unverified"

        payload = {
            "domain": record.normalized_domain,
            "url": record.url or f"https://{record.normalized_domain}/",
            "provider": record.provider,
            "result_state": record.result_state,
            "threat_types": threat_types,
            "matched_urls": matched_urls,
            "cache_duration": record.cache_duration or "300s",
            "freshness_state": record.freshness_state,
            "retrieved_at": str(record.retrieved_at),
        }

        return EvidenceItemModel(
            evidence_uid="",  # Assigned by coordinator
            event_id=event.event_id,
            source_type="external_domain_reputation",
            observed_fact=fact_text,
            timestamp=now_str,
            hypothesis_association=hypothesis_uid,
            relation_type=relation,
            provenance=f"Google Safe Browsing API v5 (urls.search: {record.url})",
            verification_status=v_status,
            raw_payload=payload,
            content_hash=compute_payload_hash(payload),
            is_authenticated=True if v_status == "verified" else False,
            retrieval_timestamp=now_str,
        )

    def get_cached_record(self, normalized_domain: str, db: Session) -> Optional[DomainReputationRecord]:
        return (
            db.query(DomainReputationRecord)
            .filter(DomainReputationRecord.normalized_domain == normalized_domain)
            .order_by(DomainReputationRecord.retrieved_at.desc())
            .first()
        )

    def get_recent_history(self, db: Session, limit: int = 50) -> List[DomainReputationRecord]:
        return (
            db.query(DomainReputationRecord)
            .order_by(DomainReputationRecord.retrieved_at.desc())
            .limit(limit)
            .all()
        )

    def get_investigation_domains(self, investigation_id: str, db: Session) -> List[DomainReputationRecord]:
        return (
            db.query(DomainReputationRecord)
            .filter(DomainReputationRecord.investigation_id == investigation_id)
            .order_by(DomainReputationRecord.retrieved_at.desc())
            .all()
        )

    @staticmethod
    def record_to_schema(record: DomainReputationRecord) -> DomainReputationResponse:
        threat_types = []
        matched_urls = []
        pos_factors = []
        neg_factors = []
        whois = {}
        ssl = {}
        hosting = {}
        reviews = {}

        try:
            threat_types = json.loads(record.threat_types_json or "[]")
        except Exception:
            threat_types = []
        try:
            matched_urls = json.loads(record.matched_urls_json or "[]")
        except Exception:
            matched_urls = []
        try:
            pos_factors = json.loads(record.positive_factors_json or "[]")
        except Exception:
            pos_factors = []
        try:
            neg_factors = json.loads(record.negative_factors_json or "[]")
        except Exception:
            neg_factors = []
        try:
            whois = json.loads(record.whois_info_json or "{}")
        except Exception:
            whois = {}
        try:
            ssl = json.loads(record.ssl_info_json or "{}")
        except Exception:
            ssl = {}
        try:
            hosting = json.loads(record.hosting_info_json or "{}")
        except Exception:
            hosting = {}
        try:
            reviews = json.loads(record.review_summary_json or "{}")
        except Exception:
            reviews = {}

        cache_valid = _cache_record_is_valid(record)
        stored_state = record.result_state or RESULT_STATE_UNKNOWN
        
        # Canonicalize result states
        if stored_state in (STATE_THREAT_MATCH_FOUND, RESULT_STATE_KNOWN_THREAT):
            state = STATE_THREAT_MATCH_FOUND
        elif stored_state in (STATE_NO_KNOWN_THREAT_MATCH, RESULT_STATE_NO_MATCH_FOUND):
            state = STATE_NO_KNOWN_THREAT_MATCH
        elif stored_state == OUTCOME_SUSPICIOUS_INDICATORS:
            state = OUTCOME_SUSPICIOUS_INDICATORS
        elif stored_state in (STATE_BAD_REQUEST, STATE_INVALID_API_REQUEST):
            state = STATE_BAD_REQUEST
        elif stored_state == STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR:
            state = STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR
        elif stored_state == STATE_RATE_LIMITED:
            state = STATE_RATE_LIMITED
        elif stored_state == STATE_BAD_GATEWAY:
            state = STATE_BAD_GATEWAY
        elif stored_state == STATE_SERVICE_UNAVAILABLE:
            state = STATE_SERVICE_UNAVAILABLE
        elif stored_state == STATE_GATEWAY_TIMEOUT:
            state = STATE_GATEWAY_TIMEOUT
        elif stored_state == STATE_CONNECTION_TIMEOUT:
            state = STATE_CONNECTION_TIMEOUT
        elif stored_state == STATE_INVALID_URL:
            state = STATE_INVALID_URL
        elif stored_state in (STATE_CONFIGURATION_ERROR, RESULT_STATE_API_KEY_NOT_CONFIGURED):
            state = STATE_CONFIGURATION_ERROR
        elif stored_state in (STATE_PROVIDER_UNAVAILABLE, RESULT_STATE_PROVIDER_UNAVAILABLE):
            state = STATE_PROVIDER_UNAVAILABLE
        elif not cache_valid:
            state = RESULT_STATE_UNKNOWN
        else:
            state = stored_state

        is_threat = state == STATE_THREAT_MATCH_FOUND

        if state == STATE_THREAT_MATCH_FOUND:
            msg = f"Threat match found by Google Safe Browsing: {', '.join(threat_types)}"
        elif state == STATE_NO_KNOWN_THREAT_MATCH:
            msg = "No known threat match returned by Google Safe Browsing. Note: Absence of a threat match does not guarantee a URL is safe."
        elif state == OUTCOME_SUSPICIOUS_INDICATORS:
            msg = "Suspicious website indicators detected: high impersonation score, deceptive homoglyphs, or risky metadata."
        elif state == STATE_BAD_REQUEST:
            msg = "Google Safe Browsing returned HTTP 400 Bad Request / Invalid API Request."
        elif state == STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR:
            msg = "Google Safe Browsing access denied (HTTP 401/403). Verify API key and project enablement."
        elif state == STATE_RATE_LIMITED:
            msg = "Google Safe Browsing API rate limit or quota exceeded (HTTP 429)."
        elif state == STATE_BAD_GATEWAY:
            msg = "Google Safe Browsing upstream bad gateway (HTTP 502)."
        elif state == STATE_SERVICE_UNAVAILABLE:
            msg = "Google Safe Browsing service temporarily unavailable (HTTP 503)."
        elif state == STATE_GATEWAY_TIMEOUT:
            msg = "Google Safe Browsing request timed out (HTTP 504 Gateway Timeout)."
        elif state == STATE_CONNECTION_TIMEOUT:
            msg = "Connection to Google Safe Browsing endpoint timed out."
        elif state == STATE_CONFIGURATION_ERROR:
            msg = "Google Safe Browsing API key not configured or rejected. Verify GOOGLE_SAFE_BROWSING_API_KEY in backend/.env."
        elif state == STATE_PROVIDER_UNAVAILABLE:
            msg = "Google Safe Browsing provider unavailable (timeout or connection failure)."
        elif state == STATE_INVALID_URL:
            msg = "URL is invalid or malformed; cannot be queried."
        elif not cache_valid:
            msg = "Stored lookup payload failed integrity or format validation; no threat conclusion is available."
        else:
            msg = "Threat detection state unknown"

        target_url = record.url or f"https://{record.normalized_domain}/"

        lookup_id = None
        provider_evidence_hash = None
        http_status = None
        last_error = None
        outcome_state = None
        risk_score = None
        impersonation_info = {}
        domain_intelligence_info = {}
        content_analysis_info = {}
        contributing_observations = []

        try:
            raw_result = json.loads(record.raw_response_json or "{}")
            if isinstance(raw_result, dict):
                lookup_id = raw_result.get("lookup_id")
                provider_evidence_hash = raw_result.get("provider_evidence_hash")
                http_status = raw_result.get("http_status")
                last_error = raw_result.get("last_error") or raw_result.get("error")
                if raw_result.get("message"):
                    msg = raw_result.get("message")
                outcome_state = raw_result.get("outcome_state")
                risk_score = raw_result.get("risk_score")
                contributing_observations = raw_result.get("observations", [])
                impersonation_info = raw_result.get("impersonation", {})
                domain_intelligence_info = raw_result.get("intelligence", {})
                content_analysis_info = raw_result.get("content", {})
        except (TypeError, json.JSONDecodeError):
            pass

        if not impersonation_info and reviews:
            impersonation_info = reviews.get("impersonation", {})
            content_analysis_info = reviews.get("content", {})
        if not domain_intelligence_info:
            domain_intelligence_info = {
                "rdap": whois,
                "dns": hosting.get("dns", {}),
                "tls": ssl,
                "redirects": hosting.get("redirects", {}),
            }

        return DomainReputationResponse(
            id=record.id,
            lookup_id=lookup_id,
            url=target_url,
            domain=record.domain,
            normalized_domain=record.normalized_domain,
            provider=record.provider or "google_safe_browsing_v5",
            result_state=state,
            outcome_state=outcome_state or state,
            risk_score=risk_score,
            is_threat=is_threat,
            threat_types=threat_types,
            matched_urls=matched_urls,
            message=msg,
            cache_duration=record.cache_duration or "300s",
            is_cached=record.is_cached,
            freshness_state=record.freshness_state or "live_query",
            retrieved_at=record.retrieved_at,
            last_checked=record.retrieved_at,
            investigation_id=record.investigation_id,
            analyst_notes=record.analyst_notes,
            content_hash=record.content_hash,
            audit_record_digest=record.content_hash,
            provider_raw_digest=provider_evidence_hash,
            verification_status="VERIFIED (TAMPER-FREE)" if cache_valid else "TAMPER_DETECTED",
            http_status=http_status,
            last_error=last_error,
            # Multi-source intelligence
            impersonation_info=impersonation_info,
            domain_intelligence_info=domain_intelligence_info,
            content_analysis_info=content_analysis_info,
            contributing_observations=contributing_observations,
            # Backward-compat
            trust_score=record.trust_score,
            risk_level=record.risk_level or ("high_risk" if is_threat else "unknown"),
            positive_factors=pos_factors,
            negative_factors=neg_factors,
            whois_info=whois,
            ssl_info=ssl,
            hosting_info=hosting,
            review_summary=reviews,
            provider_scan_timestamp=record.provider_scan_timestamp,
        )
