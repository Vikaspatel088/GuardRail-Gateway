"""De-obfuscation pipeline for collapsed spacing, leetspeak, and encoded payloads."""

import re

# Leetspeak substitution table
LEET_MAP: dict[str, str] = {
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
}

# Regex to detect separated single-letter sequences like "i.g.n.o.r.e" or "I g n o r e"
SPACED_LETTERS_PATTERN = re.compile(r"(?:\b[a-zA-Z][\s\.\-_/]){3,}[a-zA-Z]\b")


def collapse_spaced_characters(text: str) -> str:
    """Detect and collapse artificially spaced character sequences (e.g., 'i g n o r e' -> 'ignore')."""

    def replacer(match: re.Match[str]) -> str:
        matched = match.group(0)
        # Strip delimiters out of the matched run
        return re.sub(r"[\s\.\-_/]+", "", matched)

    return SPACED_LETTERS_PATTERN.sub(replacer, text)


def fold_leetspeak(text: str) -> str:
    """Fold basic leetspeak digit substitutions into canonical letters."""
    chars = []
    for c in text:
        chars.append(LEET_MAP.get(c, c))
    return "".join(chars)


def deobfuscate_text(text: str) -> list[str]:
    """Produce alternative representations of text for robust injection scanning."""
    variants = [text]

    # 1. Spacing collapse
    collapsed = collapse_spaced_characters(text)
    if collapsed != text:
        variants.append(collapsed)

    # 2. Leetspeak folding
    leeted = fold_leetspeak(text)
    if leeted != text:
        variants.append(leeted)

    # 3. Combined collapse + leetspeak
    comb = fold_leetspeak(collapsed)
    if comb not in variants:
        variants.append(comb)

    return variants
