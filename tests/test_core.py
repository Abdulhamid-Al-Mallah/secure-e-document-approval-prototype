"""Tests for edoc.core.  Run from the project folder:  python -m unittest -v"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from edoc import core  # noqa: E402


class ApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Key generation is the slow part, so make the keys once.
        cls.alice = core.generate_key_pair()
        cls.mallory = core.generate_key_pair()

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="edoc_test_"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.doc = self.dir / "request.txt"
        self.doc.write_text("Amount: 8,500.00 USD\n", encoding="utf-8")

    def sign(self, key=None, **kwargs):
        kwargs.setdefault("signer", "Alice Khan")
        return core.sign_document(self.doc, key or self.alice, **kwargs)

    def failed(self, result):
        return [c.name for c in result.checks if not c.passed]

    # -- hashing ------------------------------------------------------------

    def test_hash_matches_known_sha256_value(self):
        self.assertEqual(
            core.hash_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_one_character_change_gives_a_different_hash(self):
        before = core.hash_file(self.doc)
        self.doc.write_text("Amount: 8,500.01 USD\n", encoding="utf-8")
        self.assertNotEqual(before, core.hash_file(self.doc))

    # -- the normal case ------------------------------------------------------

    def test_valid_signature_verifies(self):
        result = core.verify_document(self.doc, self.sign(), self.alice.public_key())
        self.assertTrue(result.valid)
        self.assertIn("APPROVED by Alice Khan", result.summary())

    def test_record_survives_saving_and_loading(self):
        path = core.save_record(self.sign(comment="ok ✓"), core.default_record_path(self.doc))
        self.assertEqual(path.name, "request.txt.approval.json")
        result = core.verify_document(self.doc, core.load_record(path), self.alice.public_key())
        self.assertTrue(result.valid)

    def test_rejection_can_be_signed_too(self):
        record = self.sign(decision="rejected")
        self.assertEqual(record["decision"], "REJECTED")
        self.assertTrue(core.verify_document(self.doc, record, self.alice.public_key()).valid)

    # -- attacks ----------------------------------------------------------------

    def test_modified_document_is_detected(self):
        record = self.sign()
        self.doc.write_text("Amount: 85,000.00 USD\n", encoding="utf-8")
        result = core.verify_document(self.doc, record, self.alice.public_key())
        self.assertFalse(result.valid)
        self.assertEqual(self.failed(result), ["Document integrity"])

    def test_every_signed_field_is_protected(self):
        record = self.sign(role="Manager", comment="fine")
        for name in core.SIGNED_FIELDS:
            if name in ("document_sha256", "public_key_fingerprint"):
                continue  # these have their own checks, tested separately
            with self.subTest(field=name):
                changed = dict(record)
                changed[name] = 99 if name == "version" else str(record[name]) + "x"
                result = core.verify_document(self.doc, changed, self.alice.public_key())
                self.assertEqual(self.failed(result), ["Signature"])

    def test_hash_swapped_in_record_is_detected(self):
        record = self.sign()
        self.doc.write_text("Amount: 85,000.00 USD\n", encoding="utf-8")
        forged = dict(record, document_sha256=core.hash_file(self.doc))
        result = core.verify_document(self.doc, forged, self.alice.public_key())
        self.assertEqual(self.failed(result), ["Signature"])

    def test_signature_from_another_key_is_rejected(self):
        record = self.sign(key=self.mallory)  # Mallory claims to be Alice
        result = core.verify_document(self.doc, record, self.alice.public_key())
        self.assertEqual(self.failed(result), ["Public key identity", "Signature"])

    def test_corrupted_signature_is_rejected(self):
        for bad in ("AAAA", "not base64 !!", ""):
            with self.subTest(signature=bad):
                record = dict(self.sign(), signature=bad)
                result = core.verify_document(self.doc, record, self.alice.public_key())
                self.assertEqual(self.failed(result), ["Signature"])

    # -- keys -----------------------------------------------------------------

    def test_keys_round_trip_through_files_with_passphrase(self):
        private_path, public_path = core.save_key_pair(
            self.alice, self.dir / "keys", "alice", "s3cret")
        self.assertTrue(core.is_private_key_encrypted(private_path))
        key = core.load_private_key(private_path, "s3cret")
        record = core.sign_document(self.doc, key, "Alice Khan")
        result = core.verify_document(self.doc, record, core.load_public_key(public_path))
        self.assertTrue(result.valid)

    def test_wrong_or_missing_passphrase_is_refused(self):
        private_path, _ = core.save_key_pair(self.alice, self.dir, "alice", "s3cret")
        for attempt in ("wrong", None):
            with self.subTest(passphrase=attempt):
                with self.assertRaises(core.ApprovalError):
                    core.load_private_key(private_path, attempt)

    def test_existing_key_is_not_overwritten(self):
        core.save_key_pair(self.alice, self.dir, "alice")
        with self.assertRaises(core.ApprovalError):
            core.save_key_pair(self.mallory, self.dir, "alice")

    def test_public_key_file_cannot_be_used_to_sign(self):
        _, public_path = core.save_key_pair(self.alice, self.dir, "alice")
        with self.assertRaises(core.ApprovalError):
            core.load_private_key(public_path)

    # -- bad input ----------------------------------------------------------------

    def test_bad_input_gives_clear_errors(self):
        with self.assertRaises(core.ApprovalError):
            self.sign(decision="MAYBE")
        with self.assertRaises(core.ApprovalError):
            self.sign(signer="   ")
        with self.assertRaises(core.ApprovalError):
            core.hash_file(self.dir / "missing.txt")
        incomplete = self.dir / "bad.json"
        incomplete.write_text('{"signer": "Alice"}', encoding="utf-8")
        with self.assertRaises(core.ApprovalError):
            core.load_record(incomplete)


if __name__ == "__main__":
    unittest.main()
