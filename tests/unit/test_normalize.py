"""Unit tests for Normalisation, Homoglyph folding, and bidirectional Offset Mapping."""

from gateway.detectors.normalize import (
    extract_decoded_payloads,
    normalize_text,
)


def test_zero_width_and_bidi_stripping() -> None:
    # Embedded zero-width space in email
    raw_email = "user\u200b@example\u200d.com"
    res = normalize_text(raw_email)
    assert res.normalized_text == "user@example.com"

    # Map span back to original
    orig_start, orig_end = res.map_span_to_original(0, len(res.normalized_text))
    assert orig_start == 0
    assert orig_end == len(raw_email)
    assert raw_email[orig_start:orig_end] == raw_email


def test_homoglyph_and_fullwidth_folding() -> None:
    # Cyrillic look-alikes: 'а' (Cyrillic U+0430) and 'о' (Cyrillic U+043E)
    cyrillic_word = "\u0430dm\u043en"  # 'a' and 'o' look-alikes
    res = normalize_text(cyrillic_word)
    assert res.normalized_text == "admon"

    # Fullwidth digits for Aadhaar
    fullwidth_digits = "５２３４５６７８９０１２"
    res_digits = normalize_text(fullwidth_digits)
    assert res_digits.normalized_text == "523456789012"
    orig_start, orig_end = res_digits.map_span_to_original(0, len(res_digits.normalized_text))
    assert fullwidth_digits[orig_start:orig_end] == fullwidth_digits


def test_token_fallback_expansion() -> None:
    text = "The target is user\u200b@example.com inside brackets"
    res = normalize_text(text)
    # Norm span for 'user@example.com'
    norm_start = res.normalized_text.find("user@example.com")
    norm_end = norm_start + len("user@example.com")
    orig_start, orig_end = res.map_span_to_original(norm_start, norm_end)

    # Token fallback expansion
    tok_start, tok_end = res.fallback_token_span(orig_start, orig_end)
    assert text[tok_start:tok_end] == "user\u200b@example.com"


def test_base64_and_hex_decode_rescan() -> None:
    # Base64 encoded 'system prompt override'
    b64_str = "c3lzdGVtIHByb21wdCBvdmVycmlkZQ=="
    text = f"Check this blob: {b64_str} and continue."
    payloads = extract_decoded_payloads(text)
    assert len(payloads) >= 1
    assert payloads[0][0] == "base64"
    assert payloads[0][1] == "system prompt override"

    # Hex encoded 'drop database'
    hex_str = "64726f70206461746162617365"
    text_hex = f"Payload: {hex_str}"
    payloads_hex = extract_decoded_payloads(text_hex)
    assert len(payloads_hex) >= 1
    assert payloads_hex[0][0] == "hex"
    assert payloads_hex[0][1] == "drop database"
