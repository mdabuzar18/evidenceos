"""Module 3: Universal Website Impersonation & Homoglyph Detection Engine.

Provides generalized domain similarity algorithms:
- Edit-distance metrics (Levenshtein, Damerau-Levenshtein, Normalized Similarity Ratio).
- Unicode confusable & homoglyph mapping (Cyrillic, Greek, numeric substitutions).
- Mixed-script and Punycode (IDN) detection.
- Suspicious subdomain keyword stuffing and brand-token displacement.
- Optional analyst-supplied protected organization/brand list comparison.

Forensic Rule: Similar-looking domains are flagged with quantified similarity
scores and objective findings; they are NEVER automatically declared malicious.
"""
import ipaddress
import re
import unicodedata
from typing import Optional, List, Dict, Any, Tuple
from urllib.parse import urlsplit
from pydantic import BaseModel, Field


# Canonical Unicode confusable substitution table (UTR #39 / IDN confusables)
HOMOGLYPH_MAP = {
    # Cyrillic lookalikes
    '\u0430': 'a',  # Cyrillic small a
    '\u0410': 'A',  # Cyrillic capital A
    '\u0441': 'c',  # Cyrillic small es
    '\u0421': 'C',  # Cyrillic capital Es
    '\u0435': 'e',  # Cyrillic small ie
    '\u0415': 'E',  # Cyrillic capital Ie
    '\u043e': 'o',  # Cyrillic small o
    '\u041e': 'O',  # Cyrillic capital O
    '\u0440': 'p',  # Cyrillic small er
    '\u0420': 'P',  # Cyrillic capital Er
    '\u0455': 's',  # Cyrillic small dze
    '\u0405': 'S',  # Cyrillic capital Dze
    '\u0445': 'x',  # Cyrillic small ha
    '\u0425': 'X',  # Cyrillic capital Ha
    '\u0443': 'y',  # Cyrillic small u
    '\u0423': 'Y',  # Cyrillic capital U
    '\u0456': 'i',  # Cyrillic small Byelorussian-Ukrainian i
    '\u0406': 'I',  # Cyrillic capital Byelorussian-Ukrainian I
    '\u0458': 'j',  # Cyrillic small je
    '\u0457': 'i',  # Cyrillic small yi
    # Greek lookalikes
    '\u03bf': 'o',  # Greek small omicron
    '\u039f': 'O',  # Greek capital Omicron
    '\u03bd': 'v',  # Greek small nu
    '\u03b9': 'i',  # Greek small iota
    '\u03ba': 'k',  # Greek small kappa
    '\u039a': 'K',  # Greek capital Kappa
    '\u03c1': 'p',  # Greek small rho
    '\u03a1': 'P',  # Greek capital Rho
    # Numeric/symbol lookalikes
    '0': 'o',
    '1': 'l',
    '3': 'e',
    '5': 's',
    '8': 'b',
    '@': 'a',
    '$': 's',
}

# Suspicious subdomain security/authentication tokens
HIGH_RISK_SUBDOMAIN_TOKENS = {
    "login", "signin", "sign-in", "log-in", "auth", "authentication",
    "secure", "security", "verify", "verification", "account", "update",
    "billing", "payment", "portal", "support", "admin", "administrator",
    "service", "recover", "recovery", "wallet", "banking", "confirm",
    "password", "passcode", "identity", "helpdesk", "validation",
}


def damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """
    Computes Damerau-Levenshtein distance between two strings,
    supporting insertion, deletion, substitution, and adjacent transposition.
    """
    d = {}
    len1 = len(s1)
    len2 = len(s2)
    for i in range(-1, len1 + 1):
        d[(i, -1)] = i + 1
    for j in range(-1, len2 + 1):
        d[(-1, j)] = j + 1

    for i in range(len1):
        for j in range(len2):
            cost = 0 if s1[i] == s2[j] else 1
            d[(i, j)] = min(
                d[(i - 1, j)] + 1,        # deletion
                d[(i, j - 1)] + 1,        # insertion
                d[(i - 1, j - 1)] + cost,  # substitution
            )
            if i > 0 and j > 0 and s1[i] == s2[j - 1] and s1[i - 1] == s2[j]:
                d[(i, j)] = min(d[(i, j)], d[(i - 2, j - 2)] + 1)  # transposition

    return d[(len1 - 1, len2 - 1)]


def string_similarity_ratio(s1: str, s2: str) -> float:
    """Calculates normalized similarity ratio in range [0.0, 1.0]."""
    if s1 == s2:
        return 1.0
    max_len = max(len(s1), len(s2))
    if max_len == 0:
        return 1.0
    dist = damerau_levenshtein_distance(s1, s2)
    return max(0.0, 1.0 - (dist / max_len))


def normalize_homoglyphs(text: str) -> Tuple[str, List[Dict[str, str]]]:
    """
    Replaces Unicode confusables with canonical Latin equivalents.
    Returns normalized text and a list of detected homoglyph substitutions.
    """
    normalized = []
    substitutions = []
    for idx, ch in enumerate(text):
        if ch in HOMOGLYPH_MAP:
            replacement = HOMOGLYPH_MAP[ch]
            substitutions.append({
                "char": ch,
                "replacement": replacement,
                "position": idx,
                "unicode_name": unicodedata.name(ch, "UNKNOWN"),
            })
            normalized.append(replacement)
        else:
            normalized.append(ch)
    return "".join(normalized), substitutions


def has_mixed_scripts(text: str) -> bool:
    """Detects whether a string mixes Latin with non-Latin scripts (e.g. Cyrillic/Greek)."""
    scripts = set()
    for ch in text:
        if ch.isalnum():
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            elif "LATIN" in name:
                scripts.add("LATIN")
            elif "ARABIC" in name:
                scripts.add("ARABIC")
    return len(scripts) > 1 and "LATIN" in scripts


class ImpersonationSignal(BaseModel):
    target_brand: str
    inspected_domain_token: str
    similarity_score: float
    edit_distance: int
    technique: str  # "homoglyph_replacement", "typosquatting", "subdomain_stuffing", "combosquatting", "exact_brand_match"
    explanation: str
    severity: str = "medium"  # "high", "medium", "low"


class ImpersonationReport(BaseModel):
    domain: str
    is_idn: bool = False
    unicode_domain: str
    has_mixed_script: bool = False
    homoglyphs_detected: List[Dict[str, Any]] = Field(default_factory=list)
    skeleton_domain: str
    subdomain_risk_tokens: List[str] = Field(default_factory=list)
    signals: List[ImpersonationSignal] = Field(default_factory=list)
    max_impersonation_score: float = 0.0
    evaluated_brands_count: int = 0
    is_impersonation_suspected: bool = False
    evaluation_status: str = "NOT_EVALUATED"  # "NOT_EVALUATED", "EVALUATED", "HOMOGLYPHS_DETECTED", "IP_ADDRESS"
    evaluation_reason: str = "No protected brand comparison set was provided."

    @property
    def brands_checked_count(self) -> int:
        return self.evaluated_brands_count


class ImpersonationDetector:
    """
    Analyzes domains for typo variations, homoglyph confusables,
    subdomain keyword stuffing, and brand impersonation.
    """

    def __init__(self, protected_brands: Optional[List[str]] = None):
        """
        protected_brands: Optional analyst-provided list of brand names / domains to protect.
        If None or empty, standard test brands are available but not hardcoded into decision logic.
        """
        self.protected_brands = [b.lower().strip() for b in (protected_brands or []) if b.strip()]

    def extract_domain_tokens(self, domain: str) -> Tuple[str, str, List[str]]:
        """
        Splits domain into (subdomain, sld, tld_parts).
        E.g. 'secure.login.example.co.uk' -> subdomain='secure.login', sld='example', tld='co.uk'.
        """
        parts = domain.lower().split(".")
        if len(parts) <= 1:
            return "", domain.lower(), []

        # Handle two-part TLDs (co.uk, com.au, edu.pk, etc.)
        two_part_tlds = {"co.uk", "org.uk", "gov.uk", "com.au", "net.au", "co.nz", "com.br", "co.jp", "com.sg"}
        if len(parts) >= 3 and f"{parts[-2]}.{parts[-1]}" in two_part_tlds:
            tld = f"{parts[-2]}.{parts[-1]}"
            sld = parts[-3]
            subdomain = ".".join(parts[:-3])
        else:
            tld = parts[-1]
            sld = parts[-2]
            subdomain = ".".join(parts[:-2])

        subdomain_tokens = [tok for tok in subdomain.replace("-", ".").split(".") if tok]
        return subdomain, sld, subdomain_tokens

    def analyze(self, domain_or_url: str, custom_brands: Optional[List[str]] = None) -> ImpersonationReport:
        """
        Full forensic analysis of domain for impersonation indicators.
        """
        parsed = urlsplit(domain_or_url if "://" in domain_or_url else f"https://{domain_or_url}")
        host = (parsed.hostname or domain_or_url).lower().strip().rstrip(".")

        # Brands to evaluate
        brands_to_check = set(self.protected_brands)
        if custom_brands:
            brands_to_check.update(b.lower().strip() for b in custom_brands if b.strip())

        # If host is an IP address, domain homoglyph and brand impersonation do not apply
        clean_ip_host = host.strip("[]")
        try:
            ipaddress.ip_address(clean_ip_host)
            return ImpersonationReport(
                domain=host,
                is_idn=False,
                unicode_domain=host,
                has_mixed_script=False,
                homoglyphs_detected=[],
                skeleton_domain=host,
                subdomain_risk_tokens=[],
                signals=[],
                max_impersonation_score=0.0,
                evaluated_brands_count=len(brands_to_check),
                is_impersonation_suspected=False,
                evaluation_status="IP_ADDRESS",
                evaluation_reason="Target is an IP address; brand lookalike analysis not applicable.",
            )
        except ValueError:
            pass

        # Decode IDN / Punycode
        is_idn = host.startswith("xn--") or ".xn--" in host
        try:
            unicode_host = host.encode("utf-8").decode("idna")
        except Exception:
            unicode_host = host

        # Homoglyphs and mixed scripts
        mixed_script = has_mixed_scripts(unicode_host)
        skeleton_host, homoglyph_subs = normalize_homoglyphs(unicode_host)

        # Token analysis
        subdomain_str, sld, sub_tokens = self.extract_domain_tokens(unicode_host)
        skeleton_sub, skeleton_sld, _ = self.extract_domain_tokens(skeleton_host)

        # Detect high risk tokens across subdomains and SLD tokens
        all_domain_tokens = list(sub_tokens) + [tok for tok in sld.replace("-", ".").split(".") if tok]
        flagged_sub_tokens = [tok for tok in all_domain_tokens if tok in HIGH_RISK_SUBDOMAIN_TOKENS]

        # Brands to evaluate
        brands_to_check = set(self.protected_brands)
        if custom_brands:
            brands_to_check.update(b.lower().strip() for b in custom_brands if b.strip())

        signals: List[ImpersonationSignal] = []
        max_score = 0.0

        for brand in sorted(brands_to_check):
            brand_clean = brand.lower().strip()
            if not brand_clean:
                continue

            # 1. Direct SLD comparison (typosquatting & edit distance)
            sim = string_similarity_ratio(sld, brand_clean)
            dist = damerau_levenshtein_distance(sld, brand_clean)

            if sld == brand_clean:
                # Exact SLD match is not impersonation if it's the legitimate brand domain
                signals.append(ImpersonationSignal(
                    target_brand=brand_clean,
                    inspected_domain_token=sld,
                    similarity_score=1.0,
                    edit_distance=0,
                    technique="exact_brand_match",
                    explanation=f"Domain SLD '{sld}' exactly matches target brand name.",
                    severity="low",
                ))
            elif sim >= 0.75 or (dist <= 2 and len(brand_clean) >= 4):
                # Strong typosquatting candidate
                sev = "high" if sim >= 0.85 else "medium"
                signals.append(ImpersonationSignal(
                    target_brand=brand_clean,
                    inspected_domain_token=sld,
                    similarity_score=round(sim, 3),
                    edit_distance=dist,
                    technique="typosquatting",
                    explanation=(
                        f"SLD '{sld}' has high edit-distance similarity ({sim:.1%}, distance {dist}) "
                        f"to brand '{brand_clean}'."
                    ),
                    severity=sev,
                ))
                if sim > max_score:
                    max_score = sim

            # 1b. SLD hyphenated / tokenized components (e.g. paypa1-security or login-google)
            sld_tokens = [t for t in re.split(r"[-_]", sld) if t]
            for tok in sld_tokens:
                if tok != sld:
                    tok_sim = string_similarity_ratio(tok, brand_clean)
                    tok_dist = damerau_levenshtein_distance(tok, brand_clean)
                    if tok == brand_clean:
                        signals.append(ImpersonationSignal(
                            target_brand=brand_clean,
                            inspected_domain_token=sld,
                            similarity_score=0.90,
                            edit_distance=0,
                            technique="combosquatting",
                            explanation=f"Domain SLD '{sld}' embeds exact brand token '{brand_clean}'.",
                            severity="high",
                        ))
                        if 0.90 > max_score:
                            max_score = 0.90
                    elif tok_sim >= 0.80 or (tok_dist <= 1 and len(brand_clean) >= 4):
                        signals.append(ImpersonationSignal(
                            target_brand=brand_clean,
                            inspected_domain_token=tok,
                            similarity_score=round(tok_sim, 3),
                            edit_distance=tok_dist,
                            technique="typosquatting",
                            explanation=f"Token '{tok}' in SLD '{sld}' closely resembles brand '{brand_clean}' ({tok_sim:.1%}, distance {tok_dist}).",
                            severity="high",
                        ))
                        if tok_sim > max_score:
                            max_score = tok_sim

            # 2. Skeleton SLD comparison (homoglyphs)
            if skeleton_sld != sld:
                skel_sim = string_similarity_ratio(skeleton_sld, brand_clean)
                skel_dist = damerau_levenshtein_distance(skeleton_sld, brand_clean)
                if skel_sim >= 0.85:
                    signals.append(ImpersonationSignal(
                        target_brand=brand_clean,
                        inspected_domain_token=sld,
                        similarity_score=round(skel_sim, 3),
                        edit_distance=skel_dist,
                        technique="homoglyph_replacement",
                        explanation=(
                            f"Domain SLD '{sld}' maps to skeleton '{skeleton_sld}' via Unicode homoglyphs, "
                            f"closely matching brand '{brand_clean}' ({skel_sim:.1%})."
                        ),
                        severity="high",
                    ))
                    if skel_sim > max_score:
                        max_score = skel_sim

            # 3. Subdomain displacement & keyword stuffing
            # e.g. brand in subdomain while SLD is different (paypal.com.attacker.org or login-paypal.update.net)
            if brand_clean in sub_tokens or any(brand_clean in tok for tok in sub_tokens):
                if sld != brand_clean:
                    signals.append(ImpersonationSignal(
                        target_brand=brand_clean,
                        inspected_domain_token=subdomain_str,
                        similarity_score=0.90,
                        edit_distance=0,
                        technique="subdomain_stuffing",
                        explanation=(
                            f"Brand keyword '{brand_clean}' is stuffed into subdomain '{subdomain_str}', "
                            f"while registered domain is '{sld}'."
                        ),
                        severity="high",
                    ))
                    if 0.90 > max_score:
                        max_score = 0.90

            # 3b. Subdomain typosquatting (e.g. 'paypaal-login' in subdomain)
            for sub_tok in sub_tokens:
                sub_sim = string_similarity_ratio(sub_tok, brand_clean)
                sub_dist = damerau_levenshtein_distance(sub_tok, brand_clean)
                if (sub_sim >= 0.75 or (sub_dist <= 2 and len(brand_clean) >= 4)) and sub_tok != sld and sub_tok != brand_clean:
                    signals.append(ImpersonationSignal(
                        target_brand=brand_clean,
                        inspected_domain_token=sub_tok,
                        similarity_score=round(sub_sim, 3),
                        edit_distance=sub_dist,
                        technique="subdomain_stuffing",
                        explanation=(
                            f"Subdomain token '{sub_tok}' has high edit-distance similarity ({sub_sim:.1%}) "
                            f"to brand '{brand_clean}', while registered domain is '{sld}'."
                        ),
                        severity="high",
                    ))
                    if sub_sim > max_score:
                        max_score = sub_sim

            # 4. Combosquatting (brand concatenated with words like -login, -security, -support)
            if sld != brand_clean and (sld.startswith(f"{brand_clean}-") or sld.endswith(f"-{brand_clean}")):
                signals.append(ImpersonationSignal(
                    target_brand=brand_clean,
                    inspected_domain_token=sld,
                    similarity_score=0.85,
                    edit_distance=damerau_levenshtein_distance(sld, brand_clean),
                    technique="combosquatting",
                    explanation=f"Domain SLD '{sld}' concatenates brand '{brand_clean}' with supplemental tokens.",
                    severity="high" if flagged_sub_tokens else "medium",
                ))
                if 0.85 > max_score:
                    max_score = 0.85

        # Check if IDN homoglyphs exist even if no specific brand list was matched
        if homoglyph_subs and not signals:
            signals.append(ImpersonationSignal(
                target_brand="unspecified",
                inspected_domain_token=unicode_host,
                similarity_score=0.70,
                edit_distance=len(homoglyph_subs),
                technique="homoglyph_replacement",
                explanation=f"Detected {len(homoglyph_subs)} Unicode confusable character(s) in domain name.",
                severity="medium",
            ))
            if 0.70 > max_score:
                max_score = 0.70

        is_suspected = max_score >= 0.75 or any(s.severity == "high" for s in signals)

        if len(brands_to_check) == 0:
            if homoglyph_subs:
                eval_status = "HOMOGLYPHS_DETECTED"
                eval_reason = f"No brand comparison set provided; detected {len(homoglyph_subs)} Unicode confusable character(s)."
            else:
                eval_status = "NOT_EVALUATED"
                eval_reason = "No protected brand comparison set was provided by the analyst."
        else:
            eval_status = "EVALUATED"
            if signals:
                eval_reason = f"Evaluated against {len(brands_to_check)} protected brand(s); {len(signals)} matching indicator(s) identified."
            else:
                eval_reason = f"Evaluated against {len(brands_to_check)} protected brand(s); no similarity detected above threshold."

        return ImpersonationReport(
            domain=host,
            is_idn=is_idn,
            unicode_domain=unicode_host,
            has_mixed_script=mixed_script,
            homoglyphs_detected=homoglyph_subs,
            skeleton_domain=skeleton_host,
            subdomain_risk_tokens=flagged_sub_tokens,
            signals=signals,
            max_impersonation_score=round(max_score, 3),
            evaluated_brands_count=len(brands_to_check),
            is_impersonation_suspected=is_suspected,
            evaluation_status=eval_status,
            evaluation_reason=eval_reason,
        )
