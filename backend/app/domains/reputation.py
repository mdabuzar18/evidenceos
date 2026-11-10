"""Module 1: Live Reputation Lookup & Multi-Source Provider Framework.

Provides modular reputation querying, distinguishes LIVE_QUERY vs CACHED results,
tracks request IDs and timestamps, and enforces the forensic rule that provider
or API failures are NEVER treated as clean or benign results.
"""
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

from app.domains.safebrowsing import (
    GoogleSafeBrowsingProvider,
    GoogleSafeBrowsingError,
    GoogleSafeBrowsingAuthError,
    GoogleSafeBrowsingQuotaError,
    GoogleSafeBrowsingTimeoutError,
    TEST_URL_MALWARE,
    TEST_URL_PHISHING,
    TEST_URL_UNWANTED,
)


class ReputationResult(BaseModel):
    """Normalized forensic result from an external reputation provider."""
    provider: str
    target_url: str
    domain: str
    request_id: str
    retrieved_at: str
    query_type: str = "LIVE_QUERY"  # "LIVE_QUERY" | "CACHED"
    cache_status: str = "MISS"       # "HIT" | "MISS" | "BYPASS"
    status: str = "SUCCESS"          # "SUCCESS" | "THREAT_MATCH" | "NO_THREAT_MATCH" | "ERROR" | "TIMEOUT" | "UNCONFIGURED"
    is_threat: bool = False
    threat_types: List[str] = Field(default_factory=list)
    matched_urls: List[str] = Field(default_factory=list)
    cache_duration: str = "300s"
    http_status: Optional[int] = None
    error_message: Optional[str] = None
    raw_evidence: Dict[str, Any] = Field(default_factory=dict)
    evidence_hash: Optional[str] = None


class BaseReputationProvider(ABC):
    """Abstract base provider for reputation lookups."""

    @abstractmethod
    def get_provider_name(self) -> str:
        """Unique identifier for this provider."""
        pass

    @abstractmethod
    def check_url(self, target_url: str, request_id: Optional[str] = None) -> ReputationResult:
        """Inspect a target URL and return normalized ReputationResult."""
        pass


class GoogleSafeBrowsingReputationAdapter(BaseReputationProvider):
    """
    Adapter wrapping GoogleSafeBrowsingProvider into the unified ReputationResult structure.
    Strictly preserves documented Safe Browsing v5 behavior and error classifications.
    """

    def __init__(self, provider: Optional[GoogleSafeBrowsingProvider] = None):
        self.provider = provider or GoogleSafeBrowsingProvider()

    def get_provider_name(self) -> str:
        return "google_safe_browsing_v5"

    def check_url(self, target_url: str, request_id: Optional[str] = None) -> ReputationResult:
        req_id = request_id or str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        now_str = now.isoformat()

        # Extract domain
        from urllib.parse import urlsplit
        domain = urlsplit(target_url).hostname or target_url

        # Check if configured
        if not self.provider.api_key or not self.provider.api_key.strip():
            return ReputationResult(
                provider=self.get_provider_name(),
                target_url=target_url,
                domain=domain,
                request_id=req_id,
                retrieved_at=now_str,
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="UNCONFIGURED",
                is_threat=False,
                threat_types=[],
                matched_urls=[],
                cache_duration="0s",
                http_status=None,
                error_message="Google Safe Browsing API key not configured.",
                raw_evidence={"status": "unconfigured"},
            )

        try:
            res = self.provider.search_urls(target_url)
            threats = res.get("threats", [])
            threat_types = res.get("threat_types", [])
            matched_urls = [t.get("url") for t in threats if isinstance(t, dict) and t.get("url")]
            is_threat = bool(threats)

            return ReputationResult(
                provider=self.get_provider_name(),
                target_url=target_url,
                domain=domain,
                request_id=req_id,
                retrieved_at=now_str,
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="THREAT_MATCH" if is_threat else "NO_THREAT_MATCH",
                is_threat=is_threat,
                threat_types=threat_types,
                matched_urls=matched_urls,
                cache_duration=res.get("cache_duration", "300s"),
                http_status=res.get("http_status", 200),
                raw_evidence=res.get("raw_response", {}),
            )

        except GoogleSafeBrowsingAuthError as ae:
            return ReputationResult(
                provider=self.get_provider_name(),
                target_url=target_url,
                domain=domain,
                request_id=req_id,
                retrieved_at=now_str,
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="ERROR",
                is_threat=False,
                threat_types=[],
                matched_urls=[],
                http_status=getattr(ae, "status_code", 403),
                error_message=f"Access Denied (HTTP 403/401): {str(ae)}",
                raw_evidence={"error": str(ae), "type": "AuthError"},
            )

        except GoogleSafeBrowsingQuotaError as qe:
            return ReputationResult(
                provider=self.get_provider_name(),
                target_url=target_url,
                domain=domain,
                request_id=req_id,
                retrieved_at=now_str,
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="ERROR",
                is_threat=False,
                threat_types=[],
                matched_urls=[],
                http_status=429,
                error_message=f"Quota Exceeded (HTTP 429): {str(qe)}",
                raw_evidence={"error": str(qe), "type": "QuotaError"},
            )

        except GoogleSafeBrowsingTimeoutError as te:
            return ReputationResult(
                provider=self.get_provider_name(),
                target_url=target_url,
                domain=domain,
                request_id=req_id,
                retrieved_at=now_str,
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="TIMEOUT",
                is_threat=False,
                threat_types=[],
                matched_urls=[],
                http_status=504,
                error_message=f"Request Timeout: {str(te)}",
                raw_evidence={"error": str(te), "type": "TimeoutError"},
            )

        except GoogleSafeBrowsingError as se:
            return ReputationResult(
                provider=self.get_provider_name(),
                target_url=target_url,
                domain=domain,
                request_id=req_id,
                retrieved_at=now_str,
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="ERROR",
                is_threat=False,
                threat_types=[],
                matched_urls=[],
                http_status=getattr(se, "status_code", 502),
                error_message=f"Provider Error: {str(se)}",
                raw_evidence={"error": str(se), "type": "ProviderError"},
            )

        except Exception as e:
            return ReputationResult(
                provider=self.get_provider_name(),
                target_url=target_url,
                domain=domain,
                request_id=req_id,
                retrieved_at=now_str,
                query_type="LIVE_QUERY",
                cache_status="MISS",
                status="ERROR",
                is_threat=False,
                threat_types=[],
                matched_urls=[],
                http_status=500,
                error_message=f"Unexpected Error: {str(e)}",
                raw_evidence={"error": str(e), "type": type(e).__name__},
            )
