import logging
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.domains.schemas import (
    DomainLookupRequest,
    DomainReputationResponse,
    ProviderStatusResponse,
    DomainHistoryResponse,
    SafeBrowsingLookupRequest,
    SafeBrowsingResponse,
)
from app.domains.service import DomainService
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
from app.domains.validator import validate_and_normalize_domain
from app.models.entities import DomainReputationRecord
from app.core.config import settings

logger = logging.getLogger(__name__)

router = APIRouter()
domain_service = DomainService()
safebrowsing_provider = GoogleSafeBrowsingProvider()


@router.post("/lookup", response_model=DomainReputationResponse)
def lookup_domain_endpoint(
    req: DomainLookupRequest,
    db: Session = Depends(get_db),
):
    """
    Investigate a URL or domain using Google Safe Browsing API v5 (urls:search).
    Normalizes input, queries cache-first, evaluates threat categories, and persists results.
    """
    target = req.get_target()
    fields_present = [k for k, v in req.model_dump().items() if v is not None]
    logger.info(
        "[DIAGNOSTIC D] At FastAPI entry: received_url=%r, fields=%s, req_id=%s",
        target,
        fields_present,
        req.request_id,
    )
    if not target or not target.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A domain or URL is required for investigation.",
        )
    try:
        record = domain_service.lookup_domain(
            raw_input=target,
            db=db,
            bypass_cache=req.bypass_cache,
            investigation_id=req.investigation_id,
            analyst_notes=req.analyst_notes,
            request_id=req.request_id,
            protected_brands=req.protected_brands,
            include_content_analysis=req.include_content_analysis,
        )
        response = DomainService.record_to_schema(record)
        if req.request_id:
            response.lookup_id = req.request_id
        return response
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(ve),
        )
    except GoogleSafeBrowsingQuotaError as qe:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Google Safe Browsing API quota exceeded: {str(qe)}",
        )
    except GoogleSafeBrowsingAuthError as ae:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Google Safe Browsing authentication/policy issue: {str(ae)}",
        )
    except GoogleSafeBrowsingTimeoutError as te:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=f"Google Safe Browsing request timed out: {str(te)}",
        )
    except GoogleSafeBrowsingError as se:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Google Safe Browsing upstream error: {str(se)}",
        )
    except Exception as e:
        logger.exception("Unexpected error in URL threat lookup")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error processing URL threat lookup.",
        )


@router.get("/history", response_model=DomainHistoryResponse)
def get_history_endpoint(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """
    Returns recent URL/domain threat lookups across all cases.
    """
    records = domain_service.get_recent_history(db=db, limit=limit)
    total = db.query(DomainReputationRecord).count()
    items = [DomainService.record_to_schema(r) for r in records]
    return DomainHistoryResponse(items=items, total_count=total)


@router.get("/status", response_model=ProviderStatusResponse)
def get_status_endpoint(db: Session = Depends(get_db)):
    """
    Returns current Google Safe Browsing API v5 provider configuration and health status.
    Never exposes raw API keys; displays securely masked credential string.
    """
    status_dict = domain_service.get_provider_status(db)
    return ProviderStatusResponse(**status_dict)


@router.get("/connectivity")
def test_connectivity_endpoint():
    """
    Actively checks live reachability to Google Safe Browsing API v5.
    Returns separated credential status, connectivity tested flag, and last error.
    """
    return safebrowsing_provider.test_connectivity()


@router.get("/investigation/{investigation_id}", response_model=List[DomainReputationResponse])
def get_investigation_domains_endpoint(
    investigation_id: str,
    db: Session = Depends(get_db),
):
    """
    Returns all domain threat records associated with a specific investigation case.
    """
    records = domain_service.get_investigation_domains(investigation_id=investigation_id, db=db)
    return [DomainService.record_to_schema(r) for r in records]


@router.get("/safebrowsing/status")
def get_safebrowsing_status_endpoint():
    """
    Returns operational status and securely masked Google Safe Browsing API v5 credentials.
    API key is NEVER exposed in plaintext.
    """
    return {
        "provider_name": "google_safe_browsing_v5",
        "status": safebrowsing_provider.get_status(),
        "masked_api_key": safebrowsing_provider.get_masked_key(),
        "base_url": safebrowsing_provider.base_url,
        "endpoint": f"{safebrowsing_provider.base_url}/urls:search",
        "test_urls": {
            "malware": TEST_URL_MALWARE,
            "phishing": TEST_URL_PHISHING,
            "unwanted": TEST_URL_UNWANTED,
        },
    }


@router.post("/safebrowsing/lookup", response_model=SafeBrowsingResponse)
def lookup_safebrowsing_endpoint(req: SafeBrowsingLookupRequest):
    """
    Inspects a URL against Google Safe Browsing API v5 (urls:search).
    Strictly uses the v5 REST endpoint and never uses deprecated v4 endpoints.
    Keeps API key exclusively on the backend.
    """
    try:
        res = safebrowsing_provider.check_url(req.url)
        return SafeBrowsingResponse(**res)
    except GoogleSafeBrowsingAuthError as ae:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(ae),
        )
    except GoogleSafeBrowsingQuotaError as qe:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(qe),
        )
    except GoogleSafeBrowsingTimeoutError as te:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(te),
        )
    except GoogleSafeBrowsingError as se:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(se),
        )
    except Exception as e:
        logger.exception("Unexpected error during Google Safe Browsing lookup")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal error processing Google Safe Browsing lookup.",
        )


@router.get("/{domain}", response_model=DomainReputationResponse)
def get_domain_endpoint(
    domain: str,
    db: Session = Depends(get_db),
):
    """
    Fetches the cached threat intelligence for a normalized domain.
    """
    try:
        norm = validate_and_normalize_domain(domain)
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

    record = domain_service.get_cached_record(norm, db)
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No threat intelligence record found for domain '{norm}'.",
        )
    return DomainService.record_to_schema(record)
