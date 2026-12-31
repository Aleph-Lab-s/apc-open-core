"""RFC 8785 JSON Canonicalization Scheme serializer.

Accepts JSON-compatible values and rejects non-finite numbers, non-string keys,
lone surrogates, and integers that cannot be represented exactly in binary64.
Object names use UTF-16 code-unit ordering.
"""

from __future__ import annotations

import json
import math
from typing import Any


class CanonicalizationError(ValueError):
    """Raised when a value cannot be represented as RFC 8785 canonical JSON."""


def _utf16_sort_key(value: str) -> bytes:
    try:
        return value.encode("utf-16-be", errors="strict")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("lone surrogate in object key") from exc


def _quote(value: str) -> str:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("lone surrogate in string") from exc
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _number(value: int | float) -> str:
    if isinstance(value, bool):
        raise CanonicalizationError("boolean is not a JSON number")
    if isinstance(value, int):
        if abs(value) <= (2**53 - 1):
            return str(value)
        try:
            as_float = float(value)
        except OverflowError as exc:
            raise CanonicalizationError("integer is outside IEEE-754 binary64 range") from exc
        if not math.isfinite(as_float) or int(as_float) != value:
            message = "integer cannot be represented exactly as IEEE-754 binary64"
            raise CanonicalizationError(message)
        return _number(as_float)
    if not math.isfinite(value):
        raise CanonicalizationError("NaN and Infinity are not valid JCS numbers")
    if value == 0:
        return "0"
    text = repr(value).lower()
    if "e" not in text:
        return text[:-2] if text.endswith(".0") else text
    mantissa, exponent_text = text.split("e", 1)
    exponent = int(exponent_text)
    sign = "-" if mantissa.startswith("-") else ""
    if sign:
        mantissa = mantissa[1:]
    decimal_at = mantissa.find(".")
    if decimal_at < 0:
        decimal_at = len(mantissa)
    digits = mantissa.replace(".", "")
    point = decimal_at + exponent
    if -6 <= exponent < 21:
        if point <= 0:
            return f"{sign}0.{('0' * -point)}{digits}"
        if point >= len(digits):
            return f"{sign}{digits}{('0' * (point - len(digits)))}"
        return f"{sign}{digits[:point]}.{digits[point:]}"
    normalized = digits[0]
    tail = digits[1:].rstrip("0")
    if tail:
        normalized += "." + tail
    exp_sign = "+" if exponent >= 0 else "-"
    return f"{sign}{normalized}e{exp_sign}{abs(exponent)}"


def _serialize(value: Any, depth: int = 0) -> str:
    if depth > 128:
        raise CanonicalizationError("maximum JSON nesting depth exceeded")
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, str):
        return _quote(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise CanonicalizationError("JSON object keys must be strings")
        keys = sorted(value, key=_utf16_sort_key)
        return "{" + ",".join(
            _quote(key) + ":" + _serialize(value[key], depth + 1) for key in keys
        ) + "}"
    raise CanonicalizationError(f"unsupported JSON type: {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Return canonical UTF-8 bytes for a JSON-compatible value."""
    return _serialize(value).encode("utf-8")


def canonical_text(value: Any) -> str:
    """Return canonical JSON text."""
    return canonicalize(value).decode("utf-8")


def strict_json_loads(raw: str | bytes) -> Any:
    """Parse JSON while rejecting duplicate keys and non-finite constants."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise CanonicalizationError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    def invalid_constant(value: str) -> None:
        raise CanonicalizationError(f"invalid JSON constant: {value}")

    try:
        parsed = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
        canonicalize(parsed)
        return parsed
    except CanonicalizationError:
        raise
    except (json.JSONDecodeError, UnicodeDecodeError, TypeError) as exc:
        raise CanonicalizationError("invalid JSON input") from exc
