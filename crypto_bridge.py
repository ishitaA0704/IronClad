"""Bridge mbedtls ECDSA P-256 signatures (DER & raw r||s) with Python cryptography."""

from __future__ import annotations

import base64
from typing import Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)


def raw_rs_to_der(raw_rs: bytes) -> bytes:
    """Convert 64-byte big-endian (r || s) ECDSA P-256 signature to ASN.1 DER."""
    if len(raw_rs) != 64:
        raise ValueError(f"Expected 64-byte raw r||s signature, got {len(raw_rs)} bytes")
    r = int.from_bytes(raw_rs[:32], byteorder="big")
    s = int.from_bytes(raw_rs[32:], byteorder="big")
    return encode_dss_signature(r, s)


def der_to_raw_rs(der_sig: bytes) -> bytes:
    """Convert ASN.1 DER ECDSA P-256 signature to 64-byte big-endian (r || s)."""
    r, s = decode_dss_signature(der_sig)
    return r.to_bytes(32, byteorder="big") + s.to_bytes(32, byteorder="big")


def _normalize_sig_bytes(signature: Union[bytes, str], sig_format: str = "auto") -> bytes:
    raw = (
        base64.b64decode(signature)
        if isinstance(signature, str)
        else bytes(signature)
    )
    if sig_format == "raw_rs":
        return raw_rs_to_der(raw)
    if sig_format == "der":
        return raw
    if len(raw) == 64 and (len(raw) == 0 or raw[0] != 0x30):
        return raw_rs_to_der(raw)
    return raw


def verify_ecdsa_p256(
    public_key: ec.EllipticCurvePublicKey,
    data: bytes,
    signature: Union[bytes, str],
    sig_format: str = "auto",
    prehashed: bool = False,
) -> bool:
    """Verify an ECDSA P-256 signature from ESP32 mbedtls (DER or raw r||s)."""
    try:
        der_sig = _normalize_sig_bytes(signature, sig_format=sig_format)
        alg = ec.ECDSA(Prehashed(hashes.SHA256())) if prehashed else ec.ECDSA(hashes.SHA256())
        public_key.verify(der_sig, data, alg)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False
