#!/usr/bin/env python3
"""
vesper-pki — Pure-Python ASN.1 DER/PEM X.509 Certificate Inspector & PKI Auditor.

Decodes X.509 v1/v3 DER and PEM certificate bundles from scratch (zero OpenSSL
or third-party cryptography dependencies) to audit cryptographic hygiene:
  • Pure ASN.1 DER Tag-Length-Value parser (SEQUENCE, SET, OID, INTEGER,
    BIT STRING, UTCTime, GeneralizedTime, Context-Specific explicit/implicit)
  • Extracts Version, Serial, Signature Algorithm OID, Issuer/Subject DNs,
    Validity Window & remaining lifetime, Public Key algorithm & bit strength,
    X.509 v3 Extensions (BasicConstraints, SubjectAltName DNS/IP)
  • Flags deprecated hashes (MD5, SHA-1), weak RSA keys (<2048-bit), expired
    or expiring-soon certificates, excessive leaf lifetimes (>398 days), and
    broken issuer → subject trust chains
  • Ships with an obsidian/burgundy Web PKI Trust-Store Workbench (`serve`)
    and a built-in synthetic DER/PEM certificate lab (`--demo`).

Part of the morrowww Security Stack — Role: Cryptography & Access Control.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import hashlib
import http.server
import json
import re
import socketserver
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"

# ANSI palette — obsidian / burgundy / white
RST = "\033[0m"
BOLD = "\033[1m"
CRIMSON = "\033[38;2;217;38;75m"
ROSE = "\033[38;2;242;107;138m"
WHITE = "\033[38;2;240;242;244m"
MUTED = "\033[38;2;140;146;156m"
GREEN = "\033[38;2;46;204;113m"
AMBER = "\033[38;2;245;176;65m"

# Standard X.509 / PKIX OIDs
OID_NAMES: Dict[str, str] = {
    # Signature algorithms
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    # Public key algorithms & curves
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.2.840.10045.3.1.7": "prime256v1 (P-256)",
    "1.3.132.0.34": "secp384r1 (P-384)",
    "1.3.132.0.35": "secp521r1 (P-521)",
    # X.500 Attribute Types
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
    # X.509 v3 Extensions
    "2.5.29.17": "subjectAltName",
    "2.5.29.19": "basicConstraints",
    "2.5.29.15": "keyUsage",
    "2.5.29.37": "extKeyUsage",
    "2.5.29.14": "subjectKeyIdentifier",
    "2.5.29.35": "authorityKeyIdentifier",
}

WEAK_SIG_OIDS = {
    "1.2.840.113549.1.1.4",   # MD5
    "1.2.840.113549.1.1.5",   # SHA-1 RSA
    "1.2.840.10045.4.1",      # SHA-1 ECDSA
}

CURVE_BITS = {
    "1.2.840.10045.3.1.7": 256,
    "1.3.132.0.34": 384,
    "1.3.132.0.35": 521,
}

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
    re.MULTILINE,
)


# ── Pure-Python ASN.1 DER Decoder ───────────────────────────────────────────

@dataclasses.dataclass
class ASN1Node:
    tag_class: int        # 0=universal, 1=application, 2=context, 3=private
    constructed: bool
    tag_number: int
    raw_value: bytes
    children: List["ASN1Node"] = dataclasses.field(default_factory=list)


def parse_der(data: bytes, offset: int = 0) -> Tuple[ASN1Node, int]:
    """Decode one ASN.1 DER TLV element starting at `offset`."""
    if offset >= len(data):
        raise ValueError("Unexpected EOF while parsing ASN.1 DER.")
    first = data[offset]
    offset += 1

    tag_class = (first >> 6) & 0x03
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F

    if tag_number == 0x1F:
        tag_number = 0
        while True:
            if offset >= len(data):
                raise ValueError("Truncated high-tag-number ASN.1 tag.")
            b = data[offset]
            offset += 1
            tag_number = (tag_number << 7) | (b & 0x7F)
            if not (b & 0x80):
                break

    if offset >= len(data):
        raise ValueError("Truncated ASN.1 length.")
    length_byte = data[offset]
    offset += 1
    if length_byte < 0x80:
        length = length_byte
    else:
        num_octets = length_byte & 0x7F
        if num_octets == 0 or offset + num_octets > len(data):
            raise ValueError("Indefinite or truncated ASN.1 DER length.")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets

    if offset + length > len(data):
        raise ValueError("ASN.1 DER element length exceeds buffer.")

    raw_val = data[offset : offset + length]
    end_pos = offset + length

    children: List[ASN1Node] = []
    if constructed:
        pos = 0
        while pos < len(raw_val):
            child, pos = parse_der(raw_val, pos)
            children.append(child)

    return ASN1Node(tag_class, constructed, tag_number, raw_val, children), end_pos


def decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [first // 40, first % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def decode_integer(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=True)


def decode_asn1_time(node: ASN1Node) -> datetime.datetime:
    text = node.raw_value.decode("ascii")
    if node.tag_number == 23:  # UTCTime: YYMMDDHHMMSSZ
        yy = int(text[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return datetime.datetime(
            year,
            int(text[2:4]),
            int(text[4:6]),
            int(text[6:8]),
            int(text[8:10]),
            int(text[10:12]),
            tzinfo=datetime.timezone.utc,
        )
    if node.tag_number == 24:  # GeneralizedTime: YYYYMMDDHHMMSSZ
        return datetime.datetime(
            int(text[0:4]),
            int(text[4:6]),
            int(text[6:8]),
            int(text[8:10]),
            int(text[10:12]),
            int(text[12:14]),
            tzinfo=datetime.timezone.utc,
        )
    raise ValueError(f"Unsupported ASN.1 time tag {node.tag_number}")


def decode_dn(seq_node: ASN1Node) -> Dict[str, str]:
    dn: Dict[str, str] = {}
    for rdn_set in seq_node.children:
        for atv in rdn_set.children:
            if len(atv.children) >= 2:
                oid = decode_oid(atv.children[0].raw_value)
                key = OID_NAMES.get(oid, oid)
                val = atv.children[1].raw_value.decode("utf-8", errors="replace")
                dn[key] = val
    return dn


def format_dn(dn: Dict[str, str]) -> str:
    order = ["CN", "OU", "O", "L", "ST", "C"]
    parts = [f"{k}={dn[k]}" for k in order if k in dn]
    for k, v in dn.items():
        if k not in order:
            parts.append(f"{k}={v}")
    return ", ".join(parts) if parts else "<empty>"


# ── X.509 Certificate Model & Parser ────────────────────────────────────────

@dataclasses.dataclass
class AuditFinding:
    severity: str   # "CRITICAL", "HIGH", "MEDIUM", "INFO"
    code: str
    message: str


@dataclasses.dataclass
class X509CertificateInfo:
    version: int
    serial_hex: str
    signature_oid: str
    signature_algorithm: str
    issuer: Dict[str, str]
    issuer_dn: str
    subject: Dict[str, str]
    subject_dn: str
    not_before: str
    not_after: str
    days_remaining: int
    lifetime_days: int
    pubkey_algorithm: str
    pubkey_bits: int
    is_ca: bool
    is_self_signed: bool
    san_entries: List[str]
    sha256_fingerprint: str
    findings: List[AuditFinding]
    hygiene_score: int

    def to_dict(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        return d


def _parse_pubkey(spki: ASN1Node) -> Tuple[str, int]:
    if len(spki.children) < 2:
        return "unknown", 0
    alg_seq = spki.children[0]
    bit_str = spki.children[1].raw_value
    alg_oid = decode_oid(alg_seq.children[0].raw_value) if alg_seq.children else ""
    alg_name = OID_NAMES.get(alg_oid, alg_oid)

    payload = bit_str[1:] if len(bit_str) > 1 else b""
    if alg_oid == "1.2.840.113549.1.1.1" and payload:
        # RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        try:
            rsa_seq, _ = parse_der(payload)
            if rsa_seq.children:
                mod = int.from_bytes(rsa_seq.children[0].raw_value, "big", signed=False)
                return "RSA", mod.bit_length()
        except ValueError:
            pass
        return "RSA", len(payload) * 8

    if alg_oid == "1.2.840.10045.2.1":
        curve_oid = decode_oid(alg_seq.children[1].raw_value) if len(alg_seq.children) > 1 else ""
        curve_name = OID_NAMES.get(curve_oid, curve_oid)
        bits = CURVE_BITS.get(curve_oid, max(0, (len(payload) - 1) * 4))
        return f"ECDSA ({curve_name})", bits

    if alg_oid == "1.3.101.112":
        return "Ed25519", 256

    return alg_name, len(payload) * 8


def _parse_extensions(ext_wrapper: ASN1Node) -> Tuple[bool, List[str]]:
    is_ca = False
    sans: List[str] = []
    ext_seq = ext_wrapper.children[0] if ext_wrapper.children else ext_wrapper
    for ext in ext_seq.children:
        if len(ext.children) < 2:
            continue
        oid = decode_oid(ext.children[0].raw_value)
        # extnValue is the last OCTET STRING child (optional critical BOOLEAN may sit in between)
        val_node = ext.children[-1]
        if oid == "2.5.29.19":  # basicConstraints
            try:
                bc, _ = parse_der(val_node.raw_value)
                if bc.children and bc.children[0].tag_number == 1:
                    is_ca = bc.children[0].raw_value != b"\x00"
            except ValueError:
                pass
        elif oid == "2.5.29.17":  # subjectAltName
            try:
                san_seq, _ = parse_der(val_node.raw_value)
                for gn in san_seq.children:
                    if gn.tag_class == 2 and gn.tag_number == 2:  # dNSName
                        sans.append("DNS:" + gn.raw_value.decode("ascii", errors="replace"))
                    elif gn.tag_class == 2 and gn.tag_number == 7 and len(gn.raw_value) == 4:
                        sans.append("IP:" + ".".join(str(b) for b in gn.raw_value))
            except ValueError:
                pass
    return is_ca, sans


def inspect_der_certificate(
    der_bytes: bytes,
    now: Optional[datetime.datetime] = None,
) -> X509CertificateInfo:
    """Parse a DER-encoded X.509 certificate and evaluate its cryptographic posture."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    cert, _ = parse_der(der_bytes)
    if not cert.constructed or len(cert.children) < 2:
        raise ValueError("Invalid X.509 Certificate top-level SEQUENCE.")

    tbs = cert.children[0]
    sig_alg_outer = cert.children[1]

    idx = 0
    version = 1
    if tbs.children and tbs.children[0].tag_class == 2 and tbs.children[0].tag_number == 0:
        version = decode_integer(tbs.children[0].children[0].raw_value) + 1
        idx = 1

    serial = abs(decode_integer(tbs.children[idx].raw_value))
    serial_hex = ":".join(f"{b:02X}" for b in serial.to_bytes(max(1, (serial.bit_length() + 7) // 8), "big"))
    tbs_sig_oid = decode_oid(tbs.children[idx + 1].children[0].raw_value)
    outer_sig_oid = decode_oid(sig_alg_outer.children[0].raw_value)
    sig_name = OID_NAMES.get(tbs_sig_oid, tbs_sig_oid)

    issuer = decode_dn(tbs.children[idx + 2])
    validity = tbs.children[idx + 3]
    not_before = decode_asn1_time(validity.children[0])
    not_after = decode_asn1_time(validity.children[1])
    subject = decode_dn(tbs.children[idx + 4])
    pubkey_alg, pubkey_bits = _parse_pubkey(tbs.children[idx + 5])

    is_ca = False
    sans: List[str] = []
    for extra in tbs.children[idx + 6 :]:
        if extra.tag_class == 2 and extra.tag_number == 3:
            is_ca, sans = _parse_extensions(extra)

    issuer_dn = format_dn(issuer)
    subject_dn = format_dn(subject)
    is_self_signed = issuer_dn == subject_dn
    days_remaining = int((not_after - now).total_seconds() // 86400)
    lifetime_days = max(0, int((not_after - not_before).total_seconds() // 86400))
    fp_sha256 = ":".join(f"{b:02X}" for b in hashlib.sha256(der_bytes).digest())

    # Cryptographic hygiene checks
    findings: List[AuditFinding] = []
    score = 100

    if tbs_sig_oid != outer_sig_oid:
        findings.append(AuditFinding("CRITICAL", "SIG_ALG_MISMATCH", "Inner tbsCertificate and outer signatureAlgorithm OIDs diverge."))
        score -= 40

    if tbs_sig_oid in WEAK_SIG_OIDS:
        findings.append(AuditFinding("CRITICAL", "WEAK_SIGNATURE", f"Deprecated collision-prone signature algorithm: {sig_name}."))
        score -= 35

    if pubkey_alg == "RSA" and pubkey_bits < 2048:
        findings.append(AuditFinding("CRITICAL", "WEAK_RSA_KEY", f"RSA key size {pubkey_bits}-bit is below the 2048-bit baseline."))
        score -= 35
    elif pubkey_alg.startswith("ECDSA") and pubkey_bits < 256:
        findings.append(AuditFinding("HIGH", "WEAK_EC_KEY", f"Elliptic curve key size {pubkey_bits}-bit is below P-256."))
        score -= 25

    if now > not_after:
        findings.append(AuditFinding("CRITICAL", "CERT_EXPIRED", f"Certificate expired {-days_remaining} days ago ({not_after.date()})."))
        score -= 35
    elif now < not_before:
        findings.append(AuditFinding("HIGH", "NOT_YET_VALID", f"Certificate validity begins in the future ({not_before.date()})."))
        score -= 20
    elif days_remaining <= 30:
        findings.append(AuditFinding("MEDIUM", "EXPIRING_SOON", f"Certificate expires within {days_remaining} days — schedule rotation."))
        score -= 10

    if not is_ca and lifetime_days > 398:
        findings.append(AuditFinding("MEDIUM", "EXCESSIVE_LIFETIME", f"Leaf certificate lifetime ({lifetime_days}d) exceeds CA/B Forum 398-day ceiling."))
        score -= 10

    if not is_ca and not sans:
        findings.append(AuditFinding("MEDIUM", "MISSING_SAN", "Leaf certificate lacks a SubjectAltName (SAN) extension (RFC 2818 deprecation)."))
        score -= 10

    if not findings:
        findings.append(AuditFinding("INFO", "PKI_CLEAN", "Certificate satisfies modern X.509 cryptographic and validity baselines."))

    return X509CertificateInfo(

# Extended engine checks pending
