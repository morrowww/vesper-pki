# vesper-pki

> **Pure-Python ASN.1 DER/PEM X.509 certificate inspector, chain validator & burgundy Web PKI Workbench** — part of the **MORROWWW Security Stack** (`Cryptography & Access Control`).

`vesper-pki` implements a zero-dependency ASN.1 DER Tag-Length-Value parser and X.509 v1/v3 certificate decoder from scratch — no `openssl`, `cryptography`, or native bindings required. It validates certificate trust chains, extracts public key bit lengths (RSA modulus, ECDSA named curves, Ed25519), and flags cryptographic hygiene regressions.

## Capabilities

- **Zero-dependency ASN.1 DER / PEM parser**: decodes `SEQUENCE`, `SET`, `OID`, `INTEGER`, `BIT STRING`, `UTCTime`, `GeneralizedTime`, and context-specific X.509 v3 extensions (`BasicConstraints`, `SubjectAltName`).
- **Cryptographic Hygiene Linting**: detects deprecated MD5/SHA-1 signatures, weak `<2048-bit` RSA keys, expired or expiring-soon certificates, leaf lifetimes exceeding the CA/B Forum 398-day ceiling, and missing `SAN` extensions.
- **Chain Topology Validation**: verifies `issuer → subject` links across PEM bundles and flags orphaned intermediates or non-CA issuers.
- **Obsidian / Burgundy Web Workbench**: run `--serve` for an interactive browser UI to inspect PEM bundles live.

## Quick Start

```bash
# Audit built-in synthetic X.509 root + intermediate + leaf + legacy lab bundle
python3 vesper_pki.py --demo

# Inspect a real PEM bundle or DER file
python3 vesper_pki.py /path/to/fullchain.pem

# Emit machine-readable JSON for PKI compliance gates
python3 vesper_pki.py --demo --json

# Launch the dark burgundy Web PKI Trust-Store Workbench (http://127.0.0.1:8445)
python3 vesper_pki.py --serve --port 8445

# Run unit tests
python3 -m unittest -v
```

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v1.3.0`** | `2026-05` | Refined obsidian/burgundy Web PKI Trust-Store Workbench UI and verified zero-OpenSSL unit test coverage. |
| **`v1.2.0`** | `2024-11` | Added Ed25519 SPKI parsing (`1.3.101.112`), CA/B Forum 398-day leaf lifetime checks, and strict non-CA issuer validation. |
| **`v1.0.0`** | `2024-01` | First stable release: PEM bundle issuer-to-subject chain validator, synthetic DER certificate builder, and Web PKI Workbench (`--serve`). |
| **`v0.7.0`** | `2023-03` | Added X.509 v3 `BasicConstraints` and `SubjectAltName` decoding plus MD5/SHA-1/weak-RSA hygiene linting. |
| **`v0.3.0`** | `2022-05` | Implemented X.509 TBSCertificate parser, UTCTime/GeneralizedTime decoding, and RSA modulus bit-length extraction. |
| **`v0.1.0`** | `2021-09` | Initial pure-Python ASN.1 DER Tag-Length-Value decoder and PKIX OID registry. |

## License

MIT — see [LICENSE](LICENSE).
