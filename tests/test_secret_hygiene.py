"""Regression tests for scripts/check_secrets_and_hygiene.py."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.check_secrets_and_hygiene import main, scan_directory


class SecretHygieneTests(unittest.TestCase):
    def test_clean_directory_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("x = 1\nprint(x)\n", encoding="utf-8")
            findings = scan_directory(root)
            self.assertEqual(findings, [])
            self.assertEqual(main(["--root", str(root)]), 0)

    def test_detects_private_key_header_without_echoing_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample = "-----BEGIN RSA " + "PRIVATE KEY-----\nnot-a-real-key\n"
            (root / "key.txt").write_text(sample, encoding="utf-8")
            findings = scan_directory(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["rule"], "private_key_header")
            self.assertNotIn("PRIVATE KEY", str(findings[0]["detail"]))
            self.assertEqual(main(["--root", str(root)]), 1)

    def test_detects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "big.bin").write_bytes(b"0" * 128)
            findings = scan_directory(root, max_file_bytes=64)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["rule"], "oversized_file")


if __name__ == "__main__":
    unittest.main()
