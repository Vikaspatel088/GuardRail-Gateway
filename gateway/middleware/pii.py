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
from typing import TYPE_CHECKING, Literal

from gateway.detectors.normalize import normalize_text
from gateway.detectors.pii_rules import PIIMatch, PIIRuleDetector, PIIType

if TYPE_CHECKING:
    from gateway.schemas import ChatCompletionResponse

PIIMode = Literal["mask", "hash", "block", "off"]


@dataclass
class PIIRedactionContext:
    """Scoped to a single request lifecycle; holds in-memory restoration mapping."""

    salt: str = field(default_factory=lambda: secrets.token_hex(4))
    counters: dict[PIIType, int] = field(default_factory=dict)
    restore_map: dict[str, str] = field(default_factory=dict)
    detected_counts: dict[str, int] = field(default_factory=dict)
    slot_to_placeholder: dict[str, str] = field(default_factory=dict)
    placeholder_to_slot: dict[str, str] = field(default_factory=dict)
    redacted_values: list[tuple[str, str]] = field(default_factory=list)

    def generate_placeholder(self, pii_type: PIIType, original_value: str, mode: PIIMode) -> str:
        """Create placeholder for redacted PII value."""
        self.detected_counts[pii_type] = self.detected_counts.get(pii_type, 0) + 1
        slot_idx = len(self.redacted_values) + 1

        if mode == "hash":
            digest = hashlib.sha256(f"{self.salt}:{original_value}".encode()).hexdigest()[:12]
            placeholder = f"[{pii_type.upper()}_HASH_{digest}]"
            canonical_slot = f"[{pii_type.upper()}_HASH_SLOT_{slot_idx}]"
        else:
            # Default: mask
            idx = self.counters.get(pii_type, 0) + 1
            self.counters[pii_type] = idx
            placeholder = f"[{pii_type.upper()}_{idx}_{self.salt}]"
            canonical_slot = f"[{pii_type.upper()}_{idx}]"

        self.restore_map[placeholder] = original_value
        self.slot_to_placeholder[canonical_slot] = placeholder
        self.placeholder_to_slot[placeholder] = canonical_slot
        self.redacted_values.append((pii_type, original_value))
        return placeholder

    def canonicalize_text_for_cache(self, text: str) -> str:
        """Replace request-salted placeholders with canonical slots for cache storage/keying."""
        if not text or not self.placeholder_to_slot:
            return text
        out = text
        for placeholder, slot in self.placeholder_to_slot.items():
            out = out.replace(placeholder, slot)
        return out

    def rehydrate_text_from_cache(self, text: str) -> str:
        """Map canonical cache slots back to this request's salted placeholders."""
        if not text or not self.slot_to_placeholder:
            return text
        out = text
        for slot, placeholder in self.slot_to_placeholder.items():
            out = out.replace(slot, placeholder)
        return out

    def canonicalize_response_for_cache(
        self, response: "ChatCompletionResponse"
    ) -> "ChatCompletionResponse":
        """Return a copy of response with salted placeholders replaced by canonical slots."""
        if not self.placeholder_to_slot or not response.choices:
            return response
        new_choices = []
        for choice in response.choices:
            msg = choice.message
            new_content = (
                self.canonicalize_text_for_cache(msg.content)
                if isinstance(msg.content, str)
                else msg.content
            )
            new_msg = msg.model_copy(update={"content": new_content})
            new_choices.append(choice.model_copy(update={"message": new_msg}))
        return response.model_copy(update={"choices": new_choices})

    def rehydrate_cached_response(
        self, response: "ChatCompletionResponse"
    ) -> "ChatCompletionResponse":
        """Map canonical slots in cached response to the current request's placeholders."""
        if not self.slot_to_placeholder or not response.choices:
            return response
        new_choices = []
        for choice in response.choices:
            msg = choice.message
            new_content = (
                self.rehydrate_text_from_cache(msg.content)
                if isinstance(msg.content, str)
                else msg.content
            )
            new_msg = msg.model_copy(update={"content": new_content})
            new_choices.append(choice.model_copy(update={"message": new_msg}))
        return response.model_copy(update={"choices": new_choices})


_PLACEHOLDER_PREFIXES = ("EMAIL_", "PHONE_", "AADHAAR_", "PAN_", "CREDIT_CARD_", "SECRET_")
_ESCAPED_PREFIXES = tuple(f"\\[{prefix}" for prefix in _PLACEHOLDER_PREFIXES)


class StreamingPIIRestorer:
    """Stateful streaming buffer that restores request-scoped placeholders across arbitrary chunk splits.

    Handles:
    - Placeholders split across 2+ chunks.
    - Nested '[' sequences (e.g. '[[EMAIL_1_abcd]') by emitting outer '[' before inner '['.
    - Escaped neutralized brackets ('\\[EMAIL_...') split across chunks, unescaping to '[EMAIL_...'
      without restoring forged placeholders.
    """

    def __init__(self, context: PIIRedactionContext, max_placeholder_len: int = 40) -> None:
        self.context = context
        self.max_placeholder_len = max_placeholder_len
        self._buffer = ""

    def feed(self, chunk: str) -> str:
        """Consume a delta text chunk and return the safe-to-emit restored prefix."""
        if not chunk:
            return ""
        self._buffer += chunk
        out_parts: list[str] = []

        while self._buffer:
            bs_pos = self._buffer.find("\\")
            br_pos = self._buffer.find("[")

            if bs_pos == -1 and br_pos == -1:
                out_parts.append(self._buffer)
                self._buffer = ""
                break

            if bs_pos != -1 and (br_pos == -1 or bs_pos < br_pos):
                if bs_pos > 0:
                    out_parts.append(self._buffer[:bs_pos])
                    self._buffer = self._buffer[bs_pos:]

                matched_prefix = next(
                    (ep for ep in _ESCAPED_PREFIXES if self._buffer.startswith(ep)),
                    None,
                )
                if matched_prefix is not None:
                    # Unescape \[TYPE_ -> [TYPE_ directly so subsequent text cannot match restore_map
                    out_parts.append(matched_prefix[1:])
                    self._buffer = self._buffer[len(matched_prefix) :]
                    continue

                if any(ep.startswith(self._buffer) for ep in _ESCAPED_PREFIXES):
                    # Partial escape sequence at chunk boundary; wait for more data
                    break

                # Regular backslash not starting an escaped placeholder prefix
                out_parts.append(self._buffer[0])
                self._buffer = self._buffer[1:]
                continue

            # br_pos != -1 and (bs_pos == -1 or br_pos < bs_pos)
            if br_pos > 0:
                out_parts.append(self._buffer[:br_pos])
                self._buffer = self._buffer[br_pos:]

            next_open = self._buffer.find("[", 1)
            closing_pos = self._buffer.find("]")

            if next_open != -1 and (closing_pos == -1 or next_open < closing_pos):
                # Nested '[' before any ']': outer '[' cannot start a placeholder
                out_parts.append(self._buffer[:next_open])
                self._buffer = self._buffer[next_open:]
                continue

            if closing_pos != -1:
                candidate = self._buffer[: closing_pos + 1]
                out_parts.append(self.context.restore_map.get(candidate, candidate))
                self._buffer = self._buffer[closing_pos + 1 :]
                continue

            if len(self._buffer) > self.max_placeholder_len:
                out_parts.append(self._buffer[0])
                self._buffer = self._buffer[1:]
                continue

            # Wait for next chunk to complete placeholder
            break

        return "".join(out_parts)

    def flush(self) -> str:
        """Flush any remaining buffered text on stream completion."""
        if not self._buffer:
            return ""
        restored = self.context.restore_map.get(self._buffer, self._buffer)
        self._buffer = ""
        return restored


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
        type_cfg = type_config or {}
        if not text:
            return text, []
        if mode == "off" and not any(v != "off" for v in type_cfg.values()):
            return text, []

        # 1. Neutralize pre-existing placeholders
        neutralized_text = self.neutralize_existing_placeholders(text)

        # 2. Normalize without casefolding so case-sensitive prefixes (e.g. AWS AKIA) still match
        norm_result = normalize_text(neutralized_text, casefold=False)

        # 3. Detect PII on normalized view and filter out types explicitly disabled via type_cfg
        raw_matches = self.detector.find_matches(norm_result.normalized_text)
        matches = [m for m in raw_matches if type_cfg.get(m.pii_type, mode) != "off"]
        if not matches:
            return neutralized_text, []

        # Check if any active match triggers 'block' under default or per-type config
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
        """Buffer chunks when an unclosed '[' or escaped '\\[' is detected."""
        restorer = StreamingPIIRestorer(context, max_placeholder_len=max_placeholder_len)

        async for chunk in chunk_generator:
            out = restorer.feed(chunk)
            if out:
                yield out

        tail = restorer.flush()
        if tail:
            yield tail
