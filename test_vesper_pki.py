import datetime
import json
import subprocess
import sys
import unittest
from pathlib import Path

from vesper_pki import (
    build_demo_bundle,
    build_synthetic_cert_pem,
    inspect_pem_bundle,
)


class TestVesperPKI(unittest.TestCase):
    def test_demo_bundle_detects_clean_and_weak_certs(self) -> None:
        report = inspect_pem_bundle(build_demo_bundle())
        self.assertEqual(report["certificate_count"], 4)
        self.assertEqual(report["chain_warnings"], [])

        by_cn = {c["subject"]["CN"]: c for c in report["certificates"]}
        self.assertEqual(by_cn["Obsidian Root CA G1"]["hygiene_score"], 100)
        self.assertEqual(by_cn["api.velvet-edge.internal"]["hygiene_score"], 100)
        self.assertEqual(by_cn["api.velvet-edge.internal"]["pubkey_algorithm"], "Ed25519")

        legacy = by_cn["legacy-vpn.corp.internal"]
        codes = {f["code"] for f in legacy["findings"]}
        self.assertIn("WEAK_SIGNATURE", codes)
        self.assertIn("WEAK_RSA_KEY", codes)
        self.assertIn("CERT_EXPIRED", codes)
        self.assertIn("MISSING_SAN", codes)
        self.assertEqual(legacy["hygiene_score"], 0)

    def test_orphaned_chain_warning(self) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        orphan = build_synthetic_cert_pem(
            serial=0x99,
            subject_cn="orphan.example.internal",
            issuer_cn="Unknown External CA",
            not_before=now - datetime.timedelta(days=5),
            not_after=now + datetime.timedelta(days=90),
            dns_sans=["orphan.example.internal"],
        )
        report = inspect_pem_bundle(orphan)
        self.assertEqual(len(report["chain_warnings"]), 1)
        self.assertIn("Orphaned issuer", report["chain_warnings"][0])

    def test_excessive_leaf_lifetime_flagged(self) -> None:
        now = datetime.datetime.now(datetime.timezone.utc)
        pem = build_synthetic_cert_pem(
            serial=0x100,
            subject_cn="longlife.internal",
            issuer_cn="longlife.internal",
            key_type="rsa_2048",
            sig_oid="1.2.840.113549.1.1.11",
            not_before=now - datetime.timedelta(days=10),
            not_after=now + datetime.timedelta(days=800),
            is_ca=False,
            dns_sans=["longlife.internal"],
        )
        report = inspect_pem_bundle(pem)
        cert = report["certificates"][0]
        self.assertEqual(cert["pubkey_algorithm"], "RSA")
        self.assertEqual(cert["pubkey_bits"], 2048)
        codes = {f["code"] for f in cert["findings"]}
        self.assertIn("EXCESSIVE_LIFETIME", codes)

    def test_cli_demo_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).parent / "vesper_pki.py"), "--demo", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["certificate_count"], 4)


if __name__ == "__main__":
    unittest.main()
