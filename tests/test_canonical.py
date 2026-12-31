import pytest

from aleph_apc_mcp.canonical import (
    CanonicalizationError,
    canonical_text,
    canonicalize,
    strict_json_loads,
)


def test_object_keys_are_sorted_by_utf16_code_units():
    value = {"\ue000": 1, "\U00010000": 2, "z": 3}
    assert canonical_text(value) == '{"z":3,"\U00010000":2,"\ue000":1}'


def test_jcs_number_formatting_matches_ecmascript_thresholds():
    value = [1.0, -0.0, 1e-6, 1e-7, 1e20, 1e21, 333333333.33333329]
    expected = (
        "[1,0,0.000001,1e-7,100000000000000000000,1e+21,"
        "333333333.3333333]"
    )
    assert canonical_text(value) == expected


def test_string_escaping_and_unicode_are_canonical():
    assert canonical_text({"s": 'a\n"\\é'}) == '{"s":"a\\n\\"\\\\é"}'


def test_duplicate_keys_are_rejected():
    with pytest.raises(CanonicalizationError, match="duplicate JSON key"):
        strict_json_loads('{"role":"staging","role":"prod"}')


def test_non_finite_and_inexact_integer_values_are_rejected():
    with pytest.raises(CanonicalizationError, match="NaN"):
        canonicalize(float("nan"))
    with pytest.raises(CanonicalizationError, match="represented exactly"):
        canonicalize(2**53 + 1)
    assert canonical_text(2**53) == "9007199254740992"
    assert canonical_text(10**20) == "100000000000000000000"
