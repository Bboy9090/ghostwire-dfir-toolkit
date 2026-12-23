import json
import os
import tempfile
import unittest

from security.dfir_triage import (
    IncidentCase,
    acquire_file_evidence,
    export_case_bundle,
    verify_case_bundle,
)


class TestHmacAndSymlink(unittest.TestCase):
    def test_symlink_refused_on_acquisition(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "real.bin")
            link = os.path.join(tmp, "link.bin")
            with open(target, "wb") as f:
                f.write(b"data")
            os.symlink(target, link)
            with self.assertRaises(ValueError):
                acquire_file_evidence(link)

    def test_keyed_hmac_rejects_naive_rehashed_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = IncidentCase(
                case_id="CASE-HMAC-1",
                title="Keyed Manifest Test",
                asset_id="host-1",
                created_at="2026-12-23T00:00:00+00:00",
            )
            bundle_path = os.path.join(tmp, "bundle.json")
            key = b"super-secret-dfir-hmac-key"
            export_case_bundle(case, bundle_path, hmac_key=key)

            self.assertTrue(verify_case_bundle(bundle_path, hmac_key=key))
            self.assertFalse(verify_case_bundle(bundle_path, hmac_key=b"wrong-key"))

            # Attacker edits case AND recomputes manifest_sha256, but cannot forge HMAC
            with open(bundle_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            raw["case"]["status"] = "closed"
            import hashlib
            raw["manifest_sha256"] = hashlib.sha256(
                json.dumps(raw["case"], sort_keys=True).encode("utf-8")
            ).hexdigest()
            with open(bundle_path, "w", encoding="utf-8") as f:
                json.dump(raw, f)

            self.assertFalse(verify_case_bundle(bundle_path, hmac_key=key))


if __name__ == "__main__":
    unittest.main()
