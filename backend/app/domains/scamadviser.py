import time
import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple
import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)


class ScamAdviserProviderError(Exception):
    """Base exception for ScamAdviser API operations."""
    def __init__(self, message: str, status_code: Optional[int] = None, retry_after: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code
        self.retry_after = retry_after


class ScamAdviserQuotaExceededError(ScamAdviserProviderError):
    """Raised when the API rate limit or monthly quota has been exceeded (HTTP 429)."""
    pass


class ScamAdviserAuthError(ScamAdviserProviderError):
    """Raised on invalid, revoked, or missing credentials (HTTP 401/403)."""
    pass


class ScamAdviserProvider:
    """
    Official API Provider adapter for ScamAdviser Website Reputation Intelligence (v2).
    Follows official cache-first protocol:
      1. Single Cache API (/v2/trust/cache?url=...) to minimize latency and load.
      2. If 404 (Cache Miss) or 503 (Stale Cache > 30 days), invokes Single API (/v2/trust?url=...).
      3. Bounded retry with exponential backoff on transient network faults.
      4. Safe normalization of dynamic result-mappers without fabricating scores.
    """
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout_sec: Optional[float] = None,
    ):
        self.api_key = (api_key if api_key is not None else settings.SCAMADVISER_API_KEY).strip()
        self.base_url = (base_url or settings.SCAMADVISER_BASE_URL).rstrip("/")
        self.timeout_sec = timeout_sec or settings.SCAMADVISER_TIMEOUT_SEC
        self._last_status: str = "unconfigured" if not self.api_key else "configured"
        self._last_check_time: Optional[datetime] = None

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key and len(self.api_key) > 5)

    def get_masked_key(self) -> str:
        if not self.is_configured:
            return "Not Configured"
        if len(self.api_key) <= 8:
            return "****" + self.api_key[-2:]
        return self.api_key[:4] + "****" + self.api_key[-4:]

    def get_status(self) -> str:
        if not self.is_configured:
            return "unconfigured"
        return self._last_status

    def _get_headers(self) -> Dict[str, str]:
        return {
            "X-API-KEY": self.api_key,
            "Accept": "application/json",
            "User-Agent": "EVIDENCEOS-Workbench/2.4 (Forensic-IDS)",
        }

    def _request_with_retry(
        self,
        client: httpx.Client,
        endpoint_path: str,
        params: Dict[str, Any],
        max_retries: int = 2,
    ) -> httpx.Response:
        """
        Executes an HTTP GET with bounded retries for transient failures.
        """
        url = f"{self.base_url}{endpoint_path}"
        headers = self._get_headers()

        last_exc: Optional[Exception] = None
        for attempt in range(max_retries + 1):
            try:
                resp = client.get(url, headers=headers, params=params, timeout=self.timeout_sec)
                # Respect rate limiting
                if resp.status_code == 429:
                    self._last_status = "quota_exceeded"
                    retry_after = None
                    if "Retry-After" in resp.headers:
                        try:
                            retry_after = int(resp.headers["Retry-After"])
                        except ValueError:
                            pass
                    raise ScamAdviserQuotaExceededError(
                        f"ScamAdviser API rate limit or quota exceeded (HTTP 429).",
                        status_code=429,
                        retry_after=retry_after,
                    )

                if resp.status_code in (401, 403):
                    self._last_status = "connection_failed"
                    raise ScamAdviserAuthError(
                        f"ScamAdviser authentication rejected (HTTP {resp.status_code}). Check API key credentials.",
                        status_code=resp.status_code,
                    )

                # Return response (including 200, 404, 503 which are meaningful protocol states)
                return resp

            except (httpx.ConnectError, httpx.ReadTimeout, httpx.ConnectTimeout) as e:
                last_exc = e
                if attempt < max_retries:
                    time.sleep(0.5 * (2 ** attempt))
                else:
                    self._last_status = "connection_failed"
                    raise ScamAdviserProviderError(
                        f"Failed to connect to ScamAdviser API at {url} after {max_retries + 1} attempts: {str(e)}",
                        status_code=504,
                    )
            except (ScamAdviserQuotaExceededError, ScamAdviserAuthError):
                raise
            except Exception as e:
                last_exc = e
                if attempt < max_retries:
                    time.sleep(0.5 * (2 ** attempt))
                else:
                    self._last_status = "connection_failed"
                    raise ScamAdviserProviderError(
                        f"Unexpected error communicating with ScamAdviser: {str(e)}"
                    )

        raise ScamAdviserProviderError(f"ScamAdviser request failed: {str(last_exc)}")

    def lookup_domain(
        self,
        normalized_domain: str,
        force_fresh: bool = False,
    ) -> Dict[str, Any]:
        """
        Executes official ScamAdviser cache-first lookup protocol:
        1. Checks /trust/cache?url={domain}
        2. If 404 or 503 (or force_fresh=True), queries /trust?url={domain}
        3. Normalizes payload into canonical schema
        """
        if not self.is_configured:
            raise ScamAdviserAuthError("ScamAdviser API key is not configured in environment.", status_code=401)

        now = datetime.now(timezone.utc)
        self._last_check_time = now

        with httpx.Client() as client:
            resp_data: Optional[Dict[str, Any]] = None
            freshness_state: str = "fresh"
            is_cached: bool = False

            if not force_fresh:
                # 1. Check Single Cache API first
                cache_resp = self._request_with_retry(
                    client=client,
                    endpoint_path="/trust/cache",
                    params={"url": normalized_domain},
                )

                if cache_resp.status_code == 200:
                    try:
                        resp_data = cache_resp.json()
                        freshness_state = "cached"
                        is_cached = True
                        self._last_status = "configured"
                    except Exception:
                        resp_data = None
                elif cache_resp.status_code == 503:
                    # Cache is stale (> 30 days) according to documentation -> trigger full scan
                    freshness_state = "stale"
                    logger.info("ScamAdviser cache stale (503) for %s; requesting live scan.", normalized_domain)
                elif cache_resp.status_code == 404:
                    # Cache miss -> trigger full scan
                    freshness_state = "live_scan"
                    logger.info("ScamAdviser cache miss (404) for %s; requesting live scan.", normalized_domain)
                else:
                    logger.warning("ScamAdviser cache endpoint returned status %d", cache_resp.status_code)

            # 2. If no valid cached response, query the Single API full scan
            if resp_data is None:
                full_resp = self._request_with_retry(
                    client=client,
                    endpoint_path="/trust",
                    params={"url": normalized_domain},
                )

                if full_resp.status_code == 200:
                    try:
                        resp_data = full_resp.json()
                        freshness_state = "live_scan"
                        is_cached = False
                        self._last_status = "configured"
                    except Exception as e:
                        raise ScamAdviserProviderError(f"ScamAdviser returned malformed JSON: {str(e)}")
                elif full_resp.status_code == 404:
                    # Domain not recognized or blocked by ScamAdviser
                    resp_data = {
                        "domain": normalized_domain,
                        "trust_score": None,
                        "status": "not_found",
                        "message": "Domain not cataloged or unresolvable by ScamAdviser.",
                    }
                    freshness_state = "unavailable"
                else:
                    raise ScamAdviserProviderError(
                        f"ScamAdviser returned unexpected HTTP {full_resp.status_code}",
                        status_code=full_resp.status_code,
                    )

            # 3. Normalize the provider response
            return self.normalize_response(normalized_domain, resp_data, freshness_state, is_cached)

    def normalize_response(
        self,
        domain: str,
        raw: Dict[str, Any],
        freshness_state: str,
        is_cached: bool,
    ) -> Dict[str, Any]:
        """
        Normalizes diverse ScamAdviser result-mappers into the standard EVIDENCEOS structure.
        Never fabricates trust scores.
        """
        data = raw.get("data", raw) if isinstance(raw, dict) else {}

        # 1. Trust Score Extraction
        trust_score_val = data.get("trust_score", data.get("score"))
        trust_score: Optional[int] = None
        if trust_score_val is not None:
            try:
                trust_score = max(1, min(100, int(float(trust_score_val))))
            except (ValueError, TypeError):
                trust_score = None

        # 2. Risk Level Categorization (ScamAdviser 1-100 Standard)
        if trust_score is not None:
            if trust_score <= 40:
                risk_level = "high_risk"
            elif trust_score <= 70:
                risk_level = "medium_risk"
            else:
                risk_level = "low_risk"
        else:
            risk_level = "unknown"

        # 3. Signals / Positive and Negative Factors
        pos_factors: List[str] = []
        neg_factors: List[str] = []

        if "positive_factors" in data and isinstance(data["positive_factors"], list):
            pos_factors.extend(data["positive_factors"])
        if "negative_factors" in data and isinstance(data["negative_factors"], list):
            neg_factors.extend(data["negative_factors"])

        signals = data.get("signals") or data.get("reasons") or data.get("warnings") or []
        if isinstance(signals, list):
            for sig in signals:
                if isinstance(sig, dict):
                    msg = sig.get("message") or sig.get("title") or str(sig)
                    sev = str(sig.get("severity", "")).lower()
                    if sev in ("high", "medium", "danger", "warning", "negative"):
                        neg_factors.append(msg)
                    else:
                        pos_factors.append(msg)
                elif isinstance(sig, str):
                    if any(w in sig.lower() for w in ("risk", "scam", "warn", "threat", "new", "blacklist", "young")):
                        neg_factors.append(sig)
                    else:
                        pos_factors.append(sig)

        # 4. WHOIS Extraction
        whois_raw = data.get("whois") or {}
        whois_info = {
            "registrar": whois_raw.get("registrar") or data.get("registrar"),
            "creation_date": whois_raw.get("created") or whois_raw.get("creation_date") or data.get("domain_created"),
            "expiry_date": whois_raw.get("expires") or whois_raw.get("expiration_date"),
            "domain_age_days": whois_raw.get("age_in_days") or data.get("domain_age_days"),
            "privacy_protected": whois_raw.get("privacy_protected") or data.get("privacy_protected"),
        }

        # 5. SSL Extraction
        ssl_raw = data.get("ssl") or {}
        ssl_info = {
            "valid": ssl_raw.get("valid") or data.get("ssl_valid"),
            "issuer": ssl_raw.get("issuer") or data.get("ssl_issuer"),
            "expiry_date": ssl_raw.get("expires") or ssl_raw.get("valid_to"),
        }

        # 6. Hosting / IP Information
        hosting_info = {
            "ip_address": data.get("ip") or data.get("ip_address"),
            "country": data.get("country") or data.get("country_code"),
            "asn": data.get("asn"),
            "nameservers": data.get("nameservers") or data.get("dns"),
        }

        # 7. Reviews
        review_summary = {
            "review_count": data.get("review_count", 0),
            "average_score": data.get("average_score"),
        }

        # 8. Provider Scan Timestamp
        scan_ts_str = data.get("scan_timestamp") or data.get("created_at") or data.get("last_checked")
        scan_ts: Optional[datetime] = None
        if scan_ts_str:
            try:
                scan_ts = datetime.fromisoformat(str(scan_ts_str).replace("Z", "+00:00"))
            except Exception:
                scan_ts = None

        return {
            "domain": domain,
            "normalized_domain": domain,
            "provider": "scamadviser",
            "trust_score": trust_score,
            "risk_level": risk_level,
            "is_cached": is_cached,
            "freshness_state": freshness_state,
            "positive_factors": pos_factors,
            "negative_factors": neg_factors,
            "whois_info": whois_info,
            "ssl_info": ssl_info,
            "hosting_info": hosting_info,
            "review_summary": review_summary,
            "raw_response": raw,
            "provider_scan_timestamp": scan_ts,
            "retrieved_at": datetime.now(timezone.utc),
        }
