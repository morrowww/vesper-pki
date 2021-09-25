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

# Core engine work in progress
