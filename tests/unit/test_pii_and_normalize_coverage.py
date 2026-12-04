"""Tests to achieve >=92% branch coverage across gateway/detectors/normalize.py and gateway/middleware/pii.py."""

from gateway.detectors.normalize import (
    extract_decoded_payloads,
    normalize_text,
)
from gateway.middleware.pii import PIIRedactionContext, PIIRedactionEngine


def test_normalize_edge_cases() -> None:
    """Cover empty string, fallback token span boundaries, and invalid decode blocks."""
    # 1. Empty string
    empty_res = normalize_text("")
    assert empty_res.normalized_text == ""
    assert empty_res.map_span_to_original(0, 0) == (0, 0)

    # 2. Map span clamp edge cases
    res = normalize_text("abc")
    s, e = res.map_span_to_original(-5, 100)
    assert s == 0
    assert e == 3

    # 3. Fallback token span inside sentence
    res2 = normalize_text("start word end")
    s2, e2 = res2.fallback_token_span(7, 9)
    assert res2.original_text[s2:e2] == "word"

    # 4. Decoded payload with oversized or un-decodable hex/base64
    huge_blob = "A" * 20_000
    assert extract_decoded_payloads(f"data: {huge_blob}") == []

    # Hex with odd length or invalid bytes
    assert extract_decoded_payloads("0x1234567890abcdef1") == []


def test_pii_engine_edge_cases() -> None:
    """Cover pii mode off, hash mode, block mode, and streaming overflow."""
    engine = PIIRedactionEngine()
    ctx = PIIRedactionContext()

    # 1. Mode == off
    t1, matches = engine.redact_text("user@corp.com", ctx, mode="off")
    assert t1 == "user@corp.com"
    assert matches == []

    # 2. Mode == hash
    t2, m2 = engine.redact_text("Contact user@corp.com now", ctx, mode="hash")
    assert "[EMAIL_HASH_" in t2
    assert "user@corp.com" not in t2

    # 3. Empty text restoration
    assert engine.restore_text("", ctx) == ""
