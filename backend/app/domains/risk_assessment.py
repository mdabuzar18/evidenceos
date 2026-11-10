"""Module 5: Final Forensic Risk Assessment & Multi-Source Evidence Synthesis.

Synthesizes evidence from:
1. Module 1: Reputation Lookups (Google Safe Browsing v5)
2. Module 2: Domain Intelligence (RDAP, DNS, TLS, Redirects)
3. Module 3: Impersonation & Homoglyphs
4. Module 4: Safe Content & Metadata

Evaluates four distinct forensic outcomes:
- KNOWN_THREAT
- SUSPICIOUS_INDICATORS
- NO_KNOWN_THREAT_MATCH
- INCONCLUSIVE

Forensic Principles:
- A lack of known threat matches is NEVER equated with website legitimacy.
- Every outcome is justified with an itemized breakdown of contributing observations.
- All evidence records maintain immutable SHA-256 integrity digests and provenance metadata.
"""
import hashlib
import json
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

from app.domains.reputation import ReputationResult
from app.domains.intelligence import DomainIntelligenceReport
from app.domains.impersonation import ImpersonationReport
from app.domains.content_analyzer import ContentAnalysisReport
from app.investigation.models import compute_payload_hash


# Forensic Result States
OUTCOME_KNOWN_THREAT = "KNOWN_THREAT"
OUTCOME_SUSPICIOUS_INDICATORS = "SUSPICIOUS_INDICATORS"
OUTCOME_NO_KNOWN_THREAT_MATCH = "NO_KNOWN_THREAT_MATCH"
OUTCOME_INCONCLUSIVE = "INCONCLUSIVE"


class RiskObservation(BaseModel):
    category: str        # "reputation", "registration", "network", "tls", "impersonation", "content"
    indicator: str       # Machine-readable token
    severity: str        # "critical", "high", "medium", "low", "info"
    description: str     # Forensic observation explanation
    source: str          # Evidence provider / module source


class UnifiedRiskAssessment(BaseModel):
    target_url: str
    domain: str
    normalized_domain: str
    request_id: str
    evaluated_at: str
    outcome_state: str   # KNOWN_THREAT, SUSPICIOUS_INDICATORS, NO_KNOWN_THREAT_MATCH, INCONCLUSIVE
    risk_level: str      # "critical", "high", "medium", "low", "clean", "unknown"
    risk_score: int      # 0 to 100
    summary_message: str
    contributing_observations: List[RiskObservation] = Field(default_factory=list)
    category_scores: Dict[str, int] = Field(default_factory=dict)
    factors_increasing_risk: List[str] = Field(default_factory=list)
    factors_reducing_risk: List[str] = Field(default_factory=list)
    unresolved_information: List[str] = Field(default_factory=list)
    reputation: Optional[ReputationResult] = None
    intelligence: Optional[DomainIntelligenceReport] = None
    impersonation: Optional[ImpersonationReport] = None
    content: Optional[ContentAnalysisReport] = None
    evidence_uid: str
    evidence_provenance: str
    content_hash: str


class RiskAssessmentEngine:
    """Evaluates multi-source forensic evidence to compute unified risk assessment."""

    def evaluate(
        self,
        target_url: str,
        domain: str,
        request_id: str,
        reputation: Optional[ReputationResult] = None,
        intelligence: Optional[DomainIntelligenceReport] = None,
        impersonation: Optional[ImpersonationReport] = None,
        content: Optional[ContentAnalysisReport] = None,
    ) -> UnifiedRiskAssessment:
        now_str = datetime.now(timezone.utc).isoformat()
        observations: List[RiskObservation] = []
        category_scores: Dict[str, int] = {
            "threat_intel": 0,
            "registration": 0,
            "dns": 0,
            "tls": 0,
            "redirects": 0,
            "impersonation": 0,
            "content": 0,
        }
        factors_increasing_risk: List[str] = []
        factors_reducing_risk: List[str] = []
        unresolved_information: List[str] = []

        # -------------------------------------------------------------
        # 1. Threat Intelligence (Google Safe Browsing v5)
        # -------------------------------------------------------------
        reputation_threat = False
        reputation_conclusive = False
        if reputation:
            if reputation.is_threat or reputation.status == "THREAT_MATCH":
                reputation_threat = True
                reputation_conclusive = True
                category_scores["threat_intel"] = 80
                cats = ", ".join(reputation.threat_types) or "Unspecified Threat"
                desc = f"Confirmed threat match by Google Safe Browsing: {cats}."
                factors_increasing_risk.append(desc)
                observations.append(RiskObservation(
                    category="threat_intel",
                    indicator="KNOWN_MALICIOUS_REPUTATION",
                    severity="critical",
                    description=desc,
                    source=reputation.provider,
                ))
            elif reputation.status == "NO_THREAT_MATCH":
                reputation_conclusive = True
                category_scores["threat_intel"] = 0
                factors_reducing_risk.append("No active threat list match returned by Google Safe Browsing.")
                observations.append(RiskObservation(
                    category="threat_intel",
                    indicator="NO_KNOWN_THREAT_LIST_MATCH",
                    severity="info",
                    description="No threat match returned by Google Safe Browsing (absence of list match does not guarantee safety).",
                    source=reputation.provider,
                ))
            elif reputation.status in ("ERROR", "TIMEOUT", "UNCONFIGURED"):
                err_msg = reputation.error_message or reputation.status
                unresolved_information.append(f"Threat intelligence lookup unavailable: {err_msg}")
                observations.append(RiskObservation(
                    category="threat_intel",
                    indicator="REPUTATION_LOOKUP_UNAVAILABLE",
                    severity="low",
                    description=f"Reputation check incomplete or failed: {err_msg}",
                    source=reputation.provider,
                ))
        else:
            unresolved_information.append("Threat intelligence lookup was not performed.")

        # -------------------------------------------------------------
        # 2. Impersonation & Homoglyphs
        # -------------------------------------------------------------
        impersonation_flagged = False
        if impersonation:
            imp_score = 0
            if impersonation.evaluation_status == "NOT_EVALUATED":
                unresolved_information.append("No protected brand comparison set configured; brand impersonation analysis was NOT_EVALUATED.")
            elif impersonation.evaluation_status == "IP_ADDRESS":
                unresolved_information.append("Target is a raw IP address; brand impersonation analysis skipped.")
            else:
                if impersonation.has_mixed_script:
                    imp_score += 35
                    impersonation_flagged = True
                    desc = "Domain combines multiple scripts (e.g. Latin and Cyrillic) indicating visual deception."
                    factors_increasing_risk.append(desc)
                    observations.append(RiskObservation(
                        category="impersonation",
                        indicator="MIXED_SCRIPT_HOMOGLYPH",
                        severity="high",
                        description=desc,
                        source="ImpersonationDetector",
                    ))

                if impersonation.homoglyphs_detected:
                    imp_score += 25
                    impersonation_flagged = True
                    char_count = len(impersonation.homoglyphs_detected)
                    desc = f"Domain contains {char_count} Unicode confusable character(s) mapping to Latin skeleton '{impersonation.skeleton_domain}'."
                    factors_increasing_risk.append(desc)
                    observations.append(RiskObservation(
                        category="impersonation",
                        indicator="CONFUSABLE_HOMOGLYPHS",
                        severity="high",
                        description=desc,
                        source="ImpersonationDetector",
                    ))

                for sig in impersonation.signals:
                    if sig.technique == "subdomain_stuffing":
                        imp_score += 35
                        impersonation_flagged = True
                        factors_increasing_risk.append(sig.explanation)
                        observations.append(RiskObservation(
                            category="impersonation",
                            indicator="SUBDOMAIN_BRAND_STUFFING",
                            severity="high",
                            description=sig.explanation,
                            source="ImpersonationDetector",
                        ))
                    elif sig.technique in ("typosquatting", "homoglyph_replacement") and sig.severity == "high":
                        imp_score += 30
                        impersonation_flagged = True
                        factors_increasing_risk.append(sig.explanation)
                        observations.append(RiskObservation(
                            category="impersonation",
                            indicator="BRAND_TYPOSQUATTING",
                            severity="high",
                            description=sig.explanation,
                            source="ImpersonationDetector",
                        ))
                    elif sig.technique == "combosquatting" and sig.severity == "high":
                        imp_score += 20
                        impersonation_flagged = True
                        factors_increasing_risk.append(sig.explanation)
                        observations.append(RiskObservation(
                            category="impersonation",
                            indicator="BRAND_COMBOSQUATTING",
                            severity="medium",
                            description=sig.explanation,
                            source="ImpersonationDetector",
                        ))

                if impersonation.subdomain_risk_tokens:
                    imp_score += 15
                    toks = ", ".join(impersonation.subdomain_risk_tokens)
                    desc = f"Subdomain contains high-risk authentication tokens: [{toks}]."
                    factors_increasing_risk.append(desc)
                    observations.append(RiskObservation(
                        category="impersonation",
                        indicator="SUSPICIOUS_SUBDOMAIN_TOKENS",
                        severity="medium",
                        description=desc,
                        source="ImpersonationDetector",
                    ))

                if imp_score == 0:
                    factors_reducing_risk.append(f"No deceptive patterns or similarity detected against {impersonation.evaluated_brands_count} protected brand(s).")

            category_scores["impersonation"] = min(50, imp_score)
        else:
            unresolved_information.append("Impersonation analysis was not performed.")

        # -------------------------------------------------------------
        # 3. Domain Registration & Age (RDAP)
        # -------------------------------------------------------------
        if intelligence and intelligence.rdap:
            if intelligence.rdap.status == "available":
                age = intelligence.rdap.domain_age_days
                if age is not None:
                    if age < 14:
                        category_scores["registration"] = 30
                        desc = f"Domain was registered very recently ({age} days old; < 14 days)."
                        factors_increasing_risk.append(desc)
                        observations.append(RiskObservation(
                            category="registration",
                            indicator="NEWLY_REGISTERED_DOMAIN",
                            severity="high",
                            description=desc,
                            source="RDAP",
                        ))
                    elif age < 60:
                        category_scores["registration"] = 15
                        desc = f"Domain is recently registered ({age} days old; < 60 days)."
                        factors_increasing_risk.append(desc)
                        observations.append(RiskObservation(
                            category="registration",
                            indicator="RECENT_DOMAIN_REGISTRATION",
                            severity="medium",
                            description=desc,
                            source="RDAP",
                        ))
                    else:
                        category_scores["registration"] = 0
                        factors_reducing_risk.append(f"Domain has an established registration history ({age} days old).")
                        observations.append(RiskObservation(
                            category="registration",
                            indicator="ESTABLISHED_DOMAIN_AGE",
                            severity="info",
                            description=f"Domain has an established registration history ({age} days old).",
                            source="RDAP",
                        ))
                else:
                    unresolved_information.append("RDAP registry provided no verified creation date; domain age could not be computed.")
            else:
                unresolved_information.append(f"RDAP registration data unavailable: {intelligence.rdap.error_message or 'No data'}.")
        else:
            unresolved_information.append("RDAP registration inspection was not performed.")

        # -------------------------------------------------------------
        # 4. DNS Infrastructure
        # -------------------------------------------------------------
        if intelligence and intelligence.dns:
            if intelligence.dns.status == "unresolvable":
                category_scores["dns"] = 15
                desc = "Domain did not resolve to any public A or AAAA records."
                factors_increasing_risk.append(desc)
                observations.append(RiskObservation(
                    category="dns",
                    indicator="UNRESOLVABLE_DNS",
                    severity="medium",
                    description=desc,
                    source="DNS",
                ))
            elif intelligence.dns.status == "resolved":
                category_scores["dns"] = 0
                num_a = len(intelligence.dns.a_records)
                num_aaaa = len(intelligence.dns.aaaa_records)
                factors_reducing_risk.append(f"DNS resolved cleanly ({num_a} A records, {num_aaaa} AAAA records).")
            else:
                unresolved_information.append(f"DNS lookup status: {intelligence.dns.status}.")
        else:
            unresolved_information.append("DNS infrastructure analysis was not performed.")

        # -------------------------------------------------------------
        # 5. TLS Certificate
        # -------------------------------------------------------------
        if intelligence and intelligence.tls:
            if intelligence.tls.status == "available":
                tls_score = 0
                if intelligence.tls.is_self_signed:
                    tls_score += 25
                    desc = "TLS certificate is self-signed or issuer matches subject."
                    factors_increasing_risk.append(desc)
                    observations.append(RiskObservation(
                        category="tls",
                        indicator="SELF_SIGNED_CERTIFICATE",
                        severity="high",
                        description=desc,
                        source="TLS",
                    ))
                elif intelligence.tls.days_until_expiration is not None and intelligence.tls.days_until_expiration < 0:
                    tls_score += 15
                    desc = "TLS certificate has expired."
                    factors_increasing_risk.append(desc)
                    observations.append(RiskObservation(
                        category="tls",
                        indicator="EXPIRED_TLS_CERTIFICATE",
                        severity="medium",
                        description=desc,
                        source="TLS",
                    ))
                if intelligence.tls.has_sct:
                    observations.append(RiskObservation(
                        category="tls",
                        indicator="CERTIFICATE_TRANSPARENCY_PRESENT",
                        severity="info",
                        description="TLS certificate includes valid Signed Certificate Timestamps (SCT).",
                        source="TLS",
                    ))
                if tls_score == 0:
                    factors_reducing_risk.append(f"Valid TLS certificate issued by '{intelligence.tls.issuer_cn or 'Trusted CA'}'.")
                category_scores["tls"] = tls_score
            else:
                unresolved_information.append(f"TLS data unavailable: {intelligence.tls.connection_error or intelligence.tls.status}; not treated as safe.")
        else:
            unresolved_information.append("TLS certificate inspection was not performed.")

        # -------------------------------------------------------------
        # 6. Redirect Behavior
        # -------------------------------------------------------------
        if intelligence and intelligence.redirects:
            redir_score = 0
            if intelligence.redirects.has_cross_domain_jump:
                redir_score += 15
                desc = f"Redirect chain navigates across multiple domains ({intelligence.redirects.initial_url} -> {intelligence.redirects.final_url})."
                factors_increasing_risk.append(desc)
                observations.append(RiskObservation(
                    category="redirects",
                    indicator="CROSS_DOMAIN_REDIRECT_JUMP",
                    severity="medium",
                    description=desc,
                    source="RedirectTracker",
                ))
            if intelligence.redirects.total_hops > 3:
                redir_score += 10
                desc = f"Excessive redirect chain depth ({intelligence.redirects.total_hops} hops)."
                factors_increasing_risk.append(desc)
            if redir_score == 0 and intelligence.redirects.total_hops > 0:
                factors_reducing_risk.append(f"Redirect chain verified ({intelligence.redirects.total_hops} safe hop(s)).")
            category_scores["redirects"] = redir_score
        else:
            unresolved_information.append("Redirect chain analysis was not performed.")

        # -------------------------------------------------------------
        # 7. Content Analysis & Credential Safety
        # -------------------------------------------------------------
        if content:
            cont_score = 0
            if content.status == "analyzed":
                if content.has_credential_form:
                    if impersonation_flagged or (intelligence and intelligence.rdap.domain_age_days and intelligence.rdap.domain_age_days < 60):
                        cont_score += 35
                        desc = "Target page hosts password/credential inputs on a newly registered or lookalike domain."
                        factors_increasing_risk.append(desc)
                        observations.append(RiskObservation(
                            category="content",
                            indicator="CREDENTIAL_FORM_ON_SUSPICIOUS_DOMAIN",
                            severity="critical",
                            description=desc,
                            source="SafeContentAnalyzer",
                        ))
                    else:
                        cont_score += 10
                        desc = "Page contains user authentication or credential input fields."
                        factors_increasing_risk.append(desc)
                        observations.append(RiskObservation(
                            category="content",
                            indicator="AUTHENTICATION_FORM_DETECTED",
                            severity="info",
                            description=desc,
                            source="SafeContentAnalyzer",
                        ))
                if cont_score == 0:
                    factors_reducing_risk.append("No credential harvesting forms detected on inspected landing page.")
            elif content.status == "CONTENT_NOT_FULLY_ANALYSED":
                unresolved_information.append(f"Content not fully analyzed: {content.analysis_summary or 'Redirect was not followed'}.")
            elif content.status == "ssrf_blocked":
                cont_score += 20
                desc = "Content fetch blocked by SSRF protection (attempted internal/non-public address access)."
                factors_increasing_risk.append(desc)
                observations.append(RiskObservation(
                    category="content",
                    indicator="SSRF_FETCH_BLOCKED",
                    severity="high",
                    description=desc,
                    source="SafeContentAnalyzer",
                ))
            else:
                unresolved_information.append(f"Content analysis status: {content.status}.")
            category_scores["content"] = cont_score
        else:
            unresolved_information.append("Safe content analysis was not performed.")

        # -------------------------------------------------------------
        # Outcome & Total Score Determination
        # -------------------------------------------------------------
        total_raw_score = sum(category_scores.values())
        capped_score = min(100, max(0, total_raw_score))

        if reputation_threat:
            outcome = OUTCOME_KNOWN_THREAT
            risk_level = "critical"
            summary = "Confirmed Threat: Domain matches active threat intelligence feeds (Google Safe Browsing)."
        elif capped_score >= 40 or impersonation_flagged:
            outcome = OUTCOME_SUSPICIOUS_INDICATORS
            risk_level = "high" if capped_score >= 60 else "medium"
            summary = f"Suspicious Indicators: Deceptive signals detected (risk score {capped_score}/100) despite clean reputation feeds."
        elif not reputation_conclusive:
            outcome = OUTCOME_INCONCLUSIVE
            risk_level = "unknown"
            summary = "Inconclusive: Threat intelligence lookup unavailable or incomplete."
        else:
            outcome = OUTCOME_NO_KNOWN_THREAT_MATCH
            risk_level = "low" if capped_score > 0 else "clean"
            summary = "No Known Threat Match: Verified across available intelligence sources; normal domain indicators."

        # Compute Evidence UID and Cryptographic Digest
        envelope_data = {
            "target_url": target_url,
            "domain": domain,
            "outcome_state": outcome,
            "risk_score": capped_score,
            "category_scores": category_scores,
            "observations_count": len(observations),
            "reputation_status": reputation.status if reputation else None,
            "evaluated_at": now_str,
        }
        chash = compute_payload_hash(envelope_data)
        ev_uid = f"EVD-RISK-{chash[:12].upper()}"

        return UnifiedRiskAssessment(
            target_url=target_url,
            domain=domain,
            normalized_domain=domain,
            request_id=request_id,
            evaluated_at=now_str,
            outcome_state=outcome,
            risk_level=risk_level,
            risk_score=capped_score,
            summary_message=summary,
            contributing_observations=observations,
            category_scores=category_scores,
            factors_increasing_risk=factors_increasing_risk,
            factors_reducing_risk=factors_reducing_risk,
            unresolved_information=unresolved_information,
            reputation=reputation,
            intelligence=intelligence,
            impersonation=impersonation,
            content=content,
            evidence_uid=ev_uid,
            evidence_provenance="EVIDENCEOS Universal Multi-Source Domain Intelligence Engine",
            content_hash=chash,
        )
