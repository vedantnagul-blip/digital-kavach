"""Regression tests for config/input_validation.py."""

from __future__ import annotations

import unittest

from config.input_validation import (
    MAX_MESSAGE_LENGTH,
    MAX_URL_LENGTH,
    validate_text_input,
    validate_url_input,
)


class InputValidationTests(unittest.TestCase):
    def test_valid_message(self) -> None:
        res = validate_text_input("  Verify your KYC now  ")
        self.assertTrue(res.valid)
        self.assertIsNone(res.verdict)
        self.assertEqual(res.value, "Verify your KYC now")

    def test_non_string_message_is_invalid_input(self) -> None:
        res = validate_text_input(None)
        self.assertFalse(res.valid)
        self.assertEqual(res.verdict, "INVALID_INPUT")

    def test_empty_message_is_invalid_input(self) -> None:
        res = validate_text_input("   \n\t  ")
        self.assertFalse(res.valid)
        self.assertEqual(res.verdict, "INVALID_INPUT")

    def test_null_byte_is_invalid_input(self) -> None:
        res = validate_text_input("hello\x00world")
        self.assertFalse(res.valid)
        self.assertEqual(res.verdict, "INVALID_INPUT")

    def test_oversized_message_is_invalid_input(self) -> None:
        res = validate_text_input("a" * (MAX_MESSAGE_LENGTH + 1))
        self.assertFalse(res.valid)
        self.assertEqual(res.verdict, "INVALID_INPUT")

    def test_url_with_whitespace_is_invalid_input(self) -> None:
        res = validate_url_input("https://example.com/path with space")
        self.assertFalse(res.valid)
        self.assertEqual(res.verdict, "INVALID_INPUT")

    def test_oversized_url_is_invalid_input(self) -> None:
        res = validate_url_input("https://example.com/" + "a" * MAX_URL_LENGTH)
        self.assertFalse(res.valid)
        self.assertEqual(res.verdict, "INVALID_INPUT")

    def test_valid_url_does_not_visit_network(self) -> None:
        res = validate_url_input("https://example.invalid/login")
        self.assertTrue(res.valid)
        self.assertEqual(res.value, "https://example.invalid/login")


if __name__ == "__main__":
    unittest.main()
