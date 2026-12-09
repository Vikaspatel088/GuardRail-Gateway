"""PII detection rules and algorithmic validators with linear-time safety.

Supported Entities:
1. Email: RFC 5322 compatible linear regex.
2. Phone:
   - Indian mobile (+91 / 0 / raw 10 digits starting with 6, 7, 8, or 9).
   - E.164 international format (+[1-9][0-9]{1,14}).
3. Aadhaar:
   - 12 digits, optional spaces/hyphens between 4-digit groups.
   - First digit cannot be '0' or '1'.
   - Algorithmic validation using the Verhoeff checksum algorithm.
4. PAN (Permanent Account Number):
   - 10 alphanumeric characters: [A-Z]{3}[CPHFATBLJG][A-Z][0-9]{4}[A-Z].
   - 4th letter MUST be a valid tax-holder entity type:
     C (Company), P (Person), H (HUF), F (Firm), A (AOP), T (Trust),
     B (BOI), L (Local Auth), J (Artificial Juridical Person), G (Govt).
5. Credit Card:
   - 13 to 19 digits with optional spaces or hyphens.
   - Algorithmic validation using the Luhn checksum algorithm.
6. Secrets / API Keys:
   - Known high-risk provider prefixes:
     - OpenAI: sk-[A-Za-z0-9_-]{20,}
     - GitHub PAT: ghp_[A-Za-z0-9]{36}, github_pat_[A-Za-z0-9_]{40,}
     - AWS Access Key: AKIA[0-9A-Z]{16}
   - Shannon entropy filter: entropy >= 3.0 bits to avoid false positives on simple words.
"""

import math
import re
from dataclasses import dataclass
from typing import Literal

PIIType = Literal["email", "phone", "aadhaar", "pan", "credit_card", "secret"]


@dataclass(frozen=True)
class PIIMatch:
    """Represents a validated PII finding within text."""

    pii_type: PIIType
    value: str
    norm_start: int
    norm_end: int


# ---------------------------------------------------------------------------
# Verhoeff Checksum Algorithm (Indian Aadhaar Number)
# ---------------------------------------------------------------------------

VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]

VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def validate_verhoeff(num_str: str) -> bool:
    """Validate numeric string using Verhoeff algorithm."""
    c = 0
    reversed_digits = [int(x) for x in reversed(num_str)]
    for i, digit in enumerate(reversed_digits):
        c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]]
    return c == 0


# ---------------------------------------------------------------------------
# Luhn Algorithm (Credit Card Numbers)
# ---------------------------------------------------------------------------


def validate_luhn(card_number_str: str) -> bool:
    """Validate digits string using Luhn algorithm."""
    digits = [int(c) for c in card_number_str if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    # Reject card numbers of all zeroes
    if all(d == 0 for d in digits):
        return False

    checksum = 0
    reverse_digits = digits[::-1]

    for i, digit in enumerate(reverse_digits):
        if i % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit

    return checksum % 10 == 0


# ---------------------------------------------------------------------------
# Shannon Entropy (Secret Keys)
# ---------------------------------------------------------------------------


def calculate_shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not data:
        return 0.0
    length = len(data)
    freq: dict[str, int] = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


# ---------------------------------------------------------------------------
# Regex Patterns (Linear-Time Safe, No Catastrophic Backtracking)
# ---------------------------------------------------------------------------

# RFC 5322 Email
EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")

# Indian Phone & E.164
# +91 or 0 followed by 10 digits starting with 6-9, or raw 10 digits (strict horizontal boundaries)
INDIAN_PHONE_REGEX = re.compile(r"(?<![\w+])(?:\+91[ \t-]?|0)?[6-9]\d{4}[ \t-]?\d{5}\b(?!-\d)")
E164_PHONE_REGEX = re.compile(r"(?<![\w+])\+[1-9](?:[ \t-]?\d){6,14}\b(?![ \t-]?\d)")

# Indian Aadhaar (12 digits, cannot start with 0 or 1)
AADHAAR_REGEX = re.compile(r"\b[2-9]\d{3}[ \t-]?\d{4}[ \t-]?\d{4}\b")

# Indian PAN: 5 uppercase letters (4th is entity type), 4 digits, 1 uppercase letter
PAN_REGEX = re.compile(r"\b[a-zA-Z]{3}[cphfatbljgCPHFATBLJG][a-zA-Z]\d{4}[a-zA-Z]\b")

# Credit Cards: 13 to 19 digits with optional horizontal spaces/dashes (4x4 and Amex 4-6-5)
CREDIT_CARD_REGEX = re.compile(
    r"\b(?:\d{4}[ \t-]?){3}\d{1,7}\b|\b\d{4}[ \t-]?\d{6}[ \t-]?\d{4,5}\b|\b\d{13,19}\b"
)

# Secrets: OpenAI, GitHub, AWS
SECRET_PREFIX_REGEX = re.compile(
    r"\b(?:sk-[a-zA-Z0-9_-]{20,}|ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{40,}|AKIA[0-9A-Z]{16})\b"
)


class PIIRuleDetector:
    """Linear-time rule-based PII detector."""

    def find_matches(self, text: str) -> list[PIIMatch]:
        """Scan text and return all validated PII matches sorted by position."""
        matches: list[PIIMatch] = []

        # 1. Email detection
        for m in EMAIL_REGEX.finditer(text):
            matches.append(PIIMatch("email", m.group(), m.start(), m.end()))

        # 2. Aadhaar detection (Must pass Verhoeff check)
        for m in AADHAAR_REGEX.finditer(text):
            raw_digits = re.sub(r"[\s-]", "", m.group())
            if len(raw_digits) == 12 and validate_verhoeff(raw_digits):
                matches.append(PIIMatch("aadhaar", m.group(), m.start(), m.end()))

        # 3. PAN Card detection (4th letter already validated by regex)
        for m in PAN_REGEX.finditer(text):
            matches.append(PIIMatch("pan", m.group(), m.start(), m.end()))

        # 4. Credit Card detection (Must pass Luhn check)
        for m in CREDIT_CARD_REGEX.finditer(text):
            raw_digits = re.sub(r"[\s-]", "", m.group())
            if validate_luhn(raw_digits):
                matches.append(PIIMatch("credit_card", m.group(), m.start(), m.end()))

        # 5. Secrets / API keys (Prefix + Entropy check >= 3.0 bits)
        for m in SECRET_PREFIX_REGEX.finditer(text):
            entropy = calculate_shannon_entropy(m.group())
            if entropy >= 3.0 or m.group().startswith("AKIA"):
                matches.append(PIIMatch("secret", m.group(), m.start(), m.end()))

        # 6. Phone Numbers (Indian mobile & E.164)
        for m in INDIAN_PHONE_REGEX.finditer(text):
            # Check not already part of an Aadhaar, Credit Card, or Secret match
            if not any(match.norm_start <= m.start() < match.norm_end for match in matches):
                matches.append(PIIMatch("phone", m.group(), m.start(), m.end()))

        for m in E164_PHONE_REGEX.finditer(text):
            e164_digits = [c for c in m.group() if c.isdigit()]
            if 7 <= len(e164_digits) <= 15 and not any(
                match.norm_start <= m.start() < match.norm_end for match in matches
            ):
                matches.append(PIIMatch("phone", m.group(), m.start(), m.end()))

        # Sort matches by start position
        matches.sort(key=lambda x: (x.norm_start, -x.norm_end))

        # Filter overlapping matches (prefer longer/earlier match)
        non_overlapping: list[PIIMatch] = []
        last_end = -1
        for match in matches:
            if match.norm_start >= last_end:
                non_overlapping.append(match)
                last_end = match.norm_end

        return non_overlapping
