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

## License

MIT — see [LICENSE](LICENSE).
