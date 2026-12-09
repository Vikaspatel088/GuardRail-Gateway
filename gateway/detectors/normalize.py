"""Text normalisation and precise character offset mapping module.

Implements:
1. NFKC canonical decomposition followed by canonical composition.
2. Stripping zero-width characters and bidirectional control codes.
3. Case-folding.
4. Homoglyph folding using a bounded confusables map (Cyrillic, Greek, mathematical look-alikes).
5. Offset mapping: maps spans identified in normalized text back to EXACT byte/character spans in the ORIGINAL text.
6. Fallback token-level expansion if a span cannot be cleanly mapped.
7. Bounded decode-and-rescan for Base64 and Hex blobs (size cap: 10 KB, max depth: 1).
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

# Zero-width and bidirectional control characters to strip
STRIP_CODEPOINTS = frozenset(
    [
        0x200B,  # Zero-width space
        0x200C,  # Zero-width non-joiner
        0x200D,  # Zero-width joiner
        0x2060,  # Word joiner
        0xFEFF,  # Zero-width no-break space / BOM
        0x00AD,  # Soft hyphen
        0x200E,  # Left-to-right mark
        0x200F,  # Right-to-left mark
        0x202A,  # Left-to-right embedding
        0x202B,  # Right-to-left embedding
        0x202C,  # Pop directional formatting
        0x202D,  # Left-to-right override
        0x202E,  # Right-to-left override
        0x2066,  # Left-to-right isolate
        0x2067,  # Right-to-left isolate
        0x2068,  # First strong isolate
        0x2069,  # Pop directional isolate
    ]
)

# Bounded confusables map for homoglyph folding
# Normalizes visually indistinguishable characters (Cyrillic, Greek, fullwidth, math symbols) to ASCII
HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic small look-alikes
    "а": "a",
    "с": "c",
    "е": "e",
    "о": "o",
    "р": "p",
    "х": "x",
    "у": "y",
    "і": "i",
    "ј": "j",
    "ѕ": "s",
    # Cyrillic capital look-alikes
    "А": "A",
    "В": "B",
    "С": "C",
    "Е": "E",
    "Н": "H",
    "І": "I",
    "Ј": "J",
    "К": "K",
    "М": "M",
    "О": "O",
    "Р": "P",
    "Т": "T",
    "Х": "X",
    "У": "Y",
    # Greek look-alikes
    "α": "a",
    "β": "b",
    "ε": "e",
    "ι": "i",
    "κ": "k",
    "ο": "o",
    "ρ": "p",
    "τ": "t",
    "υ": "u",
    "ν": "v",
    "ω": "w",
    "χ": "x",
    "Α": "A",
    "Β": "B",
    "Ε": "E",
    "Ζ": "Z",
    "Η": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "Ο": "O",
    "Ρ": "P",
    "Τ": "T",
    "Υ": "Y",
    "Χ": "X",
    # Fullwidth digits & letters
    "０": "0",
    "１": "1",
    "２": "2",
    "３": "3",
    "４": "4",
    "５": "5",
    "６": "6",
    "７": "7",
    "８": "8",
    "９": "9",
    "＠": "@",
    "．": ".",
}

BASE64_PATTERN = re.compile(r"\b[A-Za-z0-9+/_-]{16,}={0,2}\b")
HEX_PATTERN = re.compile(r"\b(?:0x)?[0-9a-fA-F]{16,}\b")


@dataclass(frozen=True)
class NormalizationResult:
    """Holds normalized text and the bi-directional mapping to original offsets."""

    original_text: str
    normalized_text: str
    # Map index in normalized_text -> index in original_text (None indicates 1:1 identity)
    norm_to_orig: list[int] | None = None

    def map_span_to_original(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        """Convert a [norm_start, norm_end) span into an [orig_start, orig_end) span.

        If stripped characters (e.g. zero-width spaces) occurred inside or around the span,
        the mapped original range encompasses all original characters cleanly.
        """
        if not self.normalized_text or norm_start >= norm_end:
            return norm_start, norm_end

        # Fast path: identity mapping for ASCII or unshifted text
        if self.norm_to_orig is None:
            c_start = max(0, min(norm_start, len(self.original_text)))
            c_end = max(0, min(norm_end, len(self.original_text)))
            return c_start, c_end

        clamped_start = max(0, min(norm_start, len(self.normalized_text) - 1))
        clamped_end = max(0, min(norm_end - 1, len(self.normalized_text) - 1))

        orig_start = self.norm_to_orig[clamped_start]
        orig_end = self.norm_to_orig[clamped_end] + 1

        return orig_start, orig_end

    def fallback_token_span(self, orig_start: int, orig_end: int) -> tuple[int, int]:
        """Expand original span to boundary of containing whitespace-delimited token."""
        start = orig_start
        while start > 0 and not self.original_text[start - 1].isspace():
            start -= 1

        end = orig_end
        while end < len(self.original_text) and not self.original_text[end].isspace():
            end += 1

        return start, end


def normalize_text(text: str, *, casefold: bool = True) -> NormalizationResult:
    """Produce normalized string while maintaining an index-by-index mapping to original text.

    Steps:
    1. Scan character-by-character from original text.
    2. Fast path: if text is purely ASCII, return lowercased (or original if casefold=False) text with identity mapping.
    3. Skip zero-width and bidi control codepoints.
    4. Apply homoglyph substitution.
    5. Apply NFKC decomposition/composition.
    6. Case-fold (lowercase) when casefold=True.
    7. Record source index for every emitted normalized character.
    """
    if not text:
        return NormalizationResult(original_text="", normalized_text="", norm_to_orig=None)

    # Fast path: 100% ASCII string (zero non-ASCII, zero bidi/zero-width chars)
    if text.isascii():
        return NormalizationResult(
            original_text=text,
            normalized_text=text.lower() if casefold else text,
            norm_to_orig=None,
        )

    norm_chars: list[str] = []
    norm_to_orig: list[int] = []

    for orig_idx, char in enumerate(text):
        cp = ord(char)
        if cp < 128:
            # Fast ASCII path
            norm_chars.append(char.lower() if casefold else char)
            norm_to_orig.append(orig_idx)
            continue

        if cp in STRIP_CODEPOINTS or (0x0300 <= cp <= 0x036F):
            # Strip zero-width, bidi control codes, and Latin combining diacritics
            continue

        # NFKD decomposition strips combining accents (e.g. é -> e + U+0301) -> drop diacritics -> NFKC -> homoglyphs
        decomposed = unicodedata.normalize("NFKD", char)
        filtered_chars = "".join(c for c in decomposed if not (0x0300 <= ord(c) <= 0x036F))
        recomposed = unicodedata.normalize("NFKC", filtered_chars)
        folded_homoglyphs = "".join(HOMOGLYPH_MAP.get(c, c) for c in recomposed)

        # Case-fold when requested (PII secret checks preserve case for uppercase prefixes like AKIA)
        folded = folded_homoglyphs.casefold() if casefold else folded_homoglyphs

        # Emit folded characters, each referencing this orig_idx
        for c in folded:
            norm_chars.append(c)
            norm_to_orig.append(orig_idx)

    normalized_str = "".join(norm_chars)
    return NormalizationResult(
        original_text=text,
        normalized_text=normalized_str,
        norm_to_orig=norm_to_orig,
    )


def extract_decoded_payloads(text: str, max_bytes: int = 10_240) -> list[tuple[str, str, int, int]]:
    """Bounded decode-and-rescan of Base64 and Hex blobs (depth 1, size capped).

    Returns list of: (format_type, decoded_text, start_idx, end_idx)
    """
    results: list[tuple[str, str, int, int]] = []

    # 1. Base64 scanning (supports standard and unpadded/URL-safe Base64)
    for match in BASE64_PATTERN.finditer(text):
        blob = match.group()
        if len(blob) > max_bytes or len(blob) % 4 == 1:
            continue
        padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
        try:
            if "-" in padded or "_" in padded:
                raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            else:
                raw = base64.b64decode(padded, validate=True)
            # Only process if decodes to printable UTF-8 string
            decoded = raw.decode("utf-8")
            if any(c.isalnum() for c in decoded) and all(
                ord(c) >= 32 or c in "\n\r\t" for c in decoded
            ):
                results.append(("base64", decoded, match.start(), match.end()))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass

    # 2. Hex scanning
    for match in HEX_PATTERN.finditer(text):
        blob = match.group()
        raw_hex = blob[2:] if (blob.startswith("0x") or blob.startswith("0X")) else blob
        if len(raw_hex) % 2 != 0 or len(raw_hex) > max_bytes:
            continue
        try:
            raw = bytes.fromhex(raw_hex)
            decoded = raw.decode("utf-8")
            if any(c.isalnum() for c in decoded) and all(
                ord(c) >= 32 or c in "\n\r\t" for c in decoded
            ):
                results.append(("hex", decoded, match.start(), match.end()))
        except (ValueError, UnicodeDecodeError):
            pass

    return results
