"""Bounded input-validation helpers for Digital Kavach.

Ensures malformed, empty, or oversized inputs fail deterministically with
INVALID_INPUT and are never classified as SAFE.
"""

from __future__ import annotations

from dataclasses import dataclass

MAX_MESSAGE_LENGTH = 10_000
MAX_URL_LENGTH = 2_048


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    verdict: str | None
    reason: str | None
    value: str


def validate_text_input(
    raw: object,
    *,
    field_name: str = "message",
    max_length: int = MAX_MESSAGE_LENGTH,
) -> ValidationResult:
    """Validate a text/message input without logging its raw content."""
    if not isinstance(raw, str):
        return ValidationResult(
            valid=False,
            verdict="INVALID_INPUT",
            reason=f"{field_name} must be a string",
            value="",
        )
    if "\x00" in raw:
        return ValidationResult(
            valid=False,
            verdict="INVALID_INPUT",
            reason=f"{field_name} contains null bytes",
            value="",
        )
    cleaned = raw.strip()
    if not cleaned:
        return ValidationResult(
            valid=False,
            verdict="INVALID_INPUT",
            reason=f"{field_name} is empty",
            value="",
        )
    if len(cleaned) > max_length:
        return ValidationResult(
            valid=False,
            verdict="INVALID_INPUT",
            reason=f"{field_name} exceeds maximum length of {max_length}",
            value="",
        )
    return ValidationResult(valid=True, verdict=None, reason=None, value=cleaned)


def validate_url_input(raw: object, *, max_length: int = MAX_URL_LENGTH) -> ValidationResult:
    """Validate a URL string structurally without visiting the URL."""
    result = validate_text_input(raw, field_name="url", max_length=max_length)
    if not result.valid:
        return result
    if any(ch.isspace() for ch in result.value):
        return ValidationResult(
            valid=False,
            verdict="INVALID_INPUT",
            reason="url must not contain whitespace",
            value="",
        )
    return result
