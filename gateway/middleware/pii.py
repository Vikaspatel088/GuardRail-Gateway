"""PII Redaction and Response Restoration Middleware.

Adheres to:
1. Detection runs on normalised text; redaction applies to ORIGINAL text via offset mapping.
2. Modes:
   - mask: [EMAIL_1_a9f3] with per-request cryptographically secure random salt.
   - hash: [HASH_EMAIL_<sha256[:12]>] deterministic hash token.
   - block: Immediate rejection returning HTTP 400 with details.
3. Restoration:
   - Request memory only. NEVER stored in Redis, Postgres, logs, or cache.
   - Streaming restorer buffers text after unmatched '[' up to max placeholder length, flushing on completion.
4. Pre-existing placeholder neutralization: Escapes any literal '[EMAIL_' or similar user input.
"""

import hashlib
import re
import secrets
from collections.abc import AsyncGenerator
from dataclasses import dataclass, field
from typing import Literal

from gateway.detectors.normalize import normalize_text
from gateway.detectors.pii_rules import PIIMatch, PIIRuleDetector, PIIType

PIIMode = Literal["mask", "hash", "block", "off"]


@dataclass
class PIIRedactionContext:
    """Scoped to a single request lifecycle; holds in-memory restoration mapping."""

    salt: str = field(default_factory=lambda: secrets.token_hex(4))
    counters: dict[PIIType, int] = field(default_factory=dict)
    restore_map: dict[str, str] = field(default_factory=dict)
    detected_counts: dict[str, int] = field(default_factory=dict)

    def generate_placeholder(self, pii_type: PIIType, original_value: str, mode: PIIMode) -> str:
        """Create placeholder for redacted PII value."""
        self.detected_counts[pii_type] = self.detected_counts.get(pii_type, 0) + 1

        if mode == "hash":
            digest = hashlib.sha256(f"{self.salt}:{original_value}".encode()).hexdigest()[:12]
            placeholder = f"[{pii_type.upper()}_HASH_{digest}]"
        else:
            # Default: mask
            idx = self.counters.get(pii_type, 0) + 1
            self.counters[pii_type] = idx
            placeholder = f"[{pii_type.upper()}_{idx}_{self.salt}]"

        self.restore_map[placeholder] = original_value
        return placeholder


class PIIRedactionEngine:
    """Orchestrates normalization, PII detection, redaction, and restoration."""

    def __init__(self) -> None:
        self.detector = PIIRuleDetector()

    def neutralize_existing_placeholders(self, text: str) -> str:
        """Escape any user-crafted strings looking like our redaction placeholders to avoid spoofing."""
        if "[" not in text:
            return text
        return re.sub(r"\[(EMAIL|PHONE|AADHAAR|PAN|CREDIT_CARD|SECRET)_", r"\\[\1_", text)

    def redact_text(
        self,
        text: str,
        context: PIIRedactionContext,
        mode: PIIMode = "mask",
        type_config: dict[str, str] | None = None,
    ) -> tuple[str, list[PIIMatch]]:
        """Normalize, detect PII, and redact the ORIGINAL text using offset mapping.

        type_config optionally overrides mode for specific PII types (e.g. {'email': 'block', 'phone': 'hash'}).
        """
        if not text or mode == "off":
            return text, []

        type_cfg = type_config or {}

        # 1. Neutralize pre-existing placeholders
        neutralized_text = self.neutralize_existing_placeholders(text)

        # 2. Normalize and compute offset map
        norm_result = normalize_text(neutralized_text)

        # 3. Detect PII on normalized view
        matches = self.detector.find_matches(norm_result.normalized_text)
        if not matches:
            return neutralized_text, []

        # Check if any match triggers 'block' under default or per-type config
        if any(type_cfg.get(m.pii_type, mode) == "block" for m in matches):
            return neutralized_text, matches

        # 4. Map normalized spans back to original offsets and replace via single-pass slice construction
        spans: list[tuple[int, int, PIIMatch]] = []
        for m in matches:
            orig_start, orig_end = norm_result.map_span_to_original(m.norm_start, m.norm_end)
            spans.append((orig_start, orig_end, m))

        spans.sort(key=lambda s: s[0])

        out_parts: list[str] = []
        last_idx = 0

        for orig_start, orig_end, match in spans:
            effective_mode = type_cfg.get(match.pii_type, mode)
            if effective_mode == "off":
                continue
            if orig_start < last_idx:
                # Discard overlapping match
                continue

            out_parts.append(neutralized_text[last_idx:orig_start])
            original_val = neutralized_text[orig_start:orig_end]
            placeholder = context.generate_placeholder(match.pii_type, original_val, effective_mode)  # type: ignore[arg-type]
            out_parts.append(placeholder)
            last_idx = orig_end

        out_parts.append(neutralized_text[last_idx:])
        return "".join(out_parts), matches

    def restore_text(self, text: str, context: PIIRedactionContext) -> str:
        """Replace all placeholders in generated text with original PII values."""
        if not text:
            return text

        restored = text
        if context.restore_map:
            for placeholder, original_value in context.restore_map.items():
                restored = restored.replace(placeholder, original_value)

        # Un-escape neutralized placeholders: replace \[ with [
        restored = re.sub(r"\\\[(EMAIL|PHONE|AADHAAR|PAN|CREDIT_CARD|SECRET)_", r"[\1_", restored)
        return restored

    async def restore_streaming(
        self,
        chunk_generator: AsyncGenerator[str, None],
        context: PIIRedactionContext,
        max_placeholder_len: int = 40,
    ) -> AsyncGenerator[str, None]:
        """Buffer chunks when an unclosed '[' is detected up to max placeholder length."""
        buffer = ""

        async for chunk in chunk_generator:
            buffer += chunk

            # While buffer has text, check if we can emit safely
            while buffer:
                bracket_pos = buffer.find("[")
                if bracket_pos == -1:
                    # No placeholder start in buffer; emit everything
                    yield buffer
                    buffer = ""
                    break

                # We have a '[' at bracket_pos
                # Emit everything prior to '['
                if bracket_pos > 0:
                    yield buffer[:bracket_pos]
                    buffer = buffer[bracket_pos:]

                # Now buffer starts with '['
                closing_pos = buffer.find("]")
                if closing_pos != -1:
                    # Complete placeholder found!
                    candidate = buffer[: closing_pos + 1]
                    restored = context.restore_map.get(candidate, candidate)
                    yield restored
                    buffer = buffer[closing_pos + 1 :]
                else:
                    # Closing bracket not found yet
                    if len(buffer) > max_placeholder_len:
                        # Exceeded max placeholder length, cannot be a valid placeholder; emit and proceed
                        yield buffer[0]
                        buffer = buffer[1:]
                    else:
                        # Wait for next chunk to complete placeholder
                        break

        # Flush any remaining buffer on stream completion
        if buffer:
            restored = context.restore_map.get(buffer, buffer)
            yield restored
