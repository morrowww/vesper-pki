# Changelog

## [1.2.0] - 2024-11-08
- Added Ed25519 public-key parsing (`1.3.101.112`) and CA/B Forum 398-day leaf lifetime audit rule.
- Hardened issuer-to-subject chain validation for non-CA issuers.

## [1.0.0] - 2024-01-19
- Added burgundy Web PKI Trust-Store Workbench (`--serve`).
- Added pure-Python DER/PEM synthetic certificate generator for offline testing.

## [0.7.0] - 2023-03-21
- Added X.509 v3 `BasicConstraints` and `SubjectAltName` decoding plus MD5/SHA-1/RSA-1024 flagging.

## [0.3.0] - 2022-05-14
- Implemented X.509 TBSCertificate parser and RSA modulus bit-length extraction.

## [0.1.0] - 2021-09-25
- Initial zero-dependency ASN.1 DER TLV decoder.
