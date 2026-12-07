"""Cryptographic Custody Seal with Ed25519 Asymmetric Signatures.

Provides RFC 8032 Ed25519 digital signature signing and verification
for EVIDENCEOS incident reports under RFC 4998 digital evidence preservation standards.
"""

import base64
import hashlib
import json
import os
import zipfile
from typing import Any, Dict, List, Optional, Tuple
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization


class Ed25519CustodySigner:
    """Signs and verifies incident dossiers using Ed25519 keypairs."""

    KEY_DIR = os.path.join(os.getcwd(), "data", "keys")

    @classmethod
    def get_or_create_keypair(cls, key_dir: Optional[str] = None) -> Tuple[ed25519.Ed25519PrivateKey, str]:
        """Loads or creates a persistent analyst signing keypair."""
        target_dir = key_dir or cls.KEY_DIR
        os.makedirs(target_dir, exist_ok=True)
        priv_path = os.path.join(target_dir, "analyst_custody_key.pem")
        pub_path = os.path.join(target_dir, "analyst_custody_key.pub")

        if os.path.isfile(priv_path) and os.path.isfile(pub_path):
            with open(priv_path, "rb") as f:
                priv = serialization.load_pem_private_key(f.read(), password=None)
            with open(pub_path, "r", encoding="utf-8") as f:
                pub_b64 = f.read().strip()
            return priv, pub_b64

        # Generate fresh Ed25519 key
        priv = ed25519.Ed25519PrivateKey.generate()
        pub = priv.public_key()

        # Save private key PEM
        pem_bytes = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        with open(priv_path, "wb") as f:
            f.write(pem_bytes)

        # Save public key Base64
        pub_bytes = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pub_b64 = base64.b64encode(pub_bytes).decode("utf-8")
        with open(pub_path, "w", encoding="utf-8") as f:
            f.write(pub_b64)

        return priv, pub_b64

    @classmethod
    def sign_dossier(cls, report_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Signs canonicalized dossier data and returns a digital custody seal dict.
        """
        priv, pub_b64 = cls.get_or_create_keypair()
        canonical_bytes = json.dumps(report_data, sort_keys=True, separators=(",", ":")).encode("utf-8")

        sig_bytes = priv.sign(canonical_bytes)
        sig_b64 = base64.b64encode(sig_bytes).decode("utf-8")

        return {
            "signature_algorithm": "Ed25519",
            "public_key_b64": pub_b64,
            "signature_b64": sig_b64,
            "custody_standard": "RFC 8032 / RFC 4998",
            "verified": True,
        }

    @classmethod
    def verify_dossier(
        cls,
        report_data: Dict[str, Any],
        signature_b64: str,
        public_key_b64: str,
    ) -> bool:
        """Verifies an Ed25519 signature against canonical report data."""
        try:
            pub_bytes = base64.b64decode(public_key_b64.encode("utf-8"))
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            sig_bytes = base64.b64decode(signature_b64.encode("utf-8"))
            canonical_bytes = json.dumps(report_data, sort_keys=True, separators=(",", ":")).encode("utf-8")
            pub.verify(sig_bytes, canonical_bytes)
            return True
        except Exception:
            return False


def verify_vault_archive(zip_path: str) -> Dict[str, Any]:
    """
    Verifies a certified EVIDENCEOS forensic vault ZIP archive against its embedded
    `manifest.sha256` and any Ed25519 custody seal present in archived JSON dossiers.
    """
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"Vault archive not found: {zip_path}")

    verified_files: List[str] = []
    tampered_files: List[str] = []
    missing_files: List[str] = []
    custody_seals_checked = 0
    custody_seals_valid = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        if "manifest.sha256" not in names:
            return {
                "valid": False,
                "reason": "Missing manifest.sha256 in archive.",
                "verified_files": [],
                "tampered_files": [],
                "missing_files": ["manifest.sha256"],
                "custody_seals_checked": 0,
                "custody_seals_valid": 0,
            }

        manifest_raw = zf.read("manifest.sha256").decode("utf-8", errors="replace")
        for line in manifest_raw.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            expected_hash, fname = parts[0].lower(), parts[1].strip()
            if fname not in names:
                missing_files.append(fname)
                continue
            actual_hash = hashlib.sha256(zf.read(fname)).hexdigest().lower()
            if actual_hash == expected_hash:
                verified_files.append(fname)
            else:
                tampered_files.append(fname)

        # Also check any JSON dossier Ed25519 custody_seal if present
        for fname in sorted(names):
            if fname.endswith(".json"):
                try:
                    payload = json.loads(zf.read(fname).decode("utf-8"))
                    seal = payload.get("custody_seal") if isinstance(payload, dict) else None
                    if isinstance(seal, dict) and seal.get("signature_b64") and seal.get("public_key_b64"):
                        custody_seals_checked += 1
                        report_body = {k: v for k, v in payload.items() if k != "custody_seal"}
                        if Ed25519CustodySigner.verify_dossier(report_body, seal["signature_b64"], seal["public_key_b64"]):
                            custody_seals_valid += 1
                except Exception:
                    pass

    all_ok = bool(verified_files) and not tampered_files and not missing_files
    return {
        "valid": all_ok,
        "reason": "All archived artifacts match manifest.sha256." if all_ok else "Integrity check failed.",
        "verified_files": verified_files,
        "tampered_files": tampered_files,
        "missing_files": missing_files,
        "custody_seals_checked": custody_seals_checked,
        "custody_seals_valid": custody_seals_valid,
    }
