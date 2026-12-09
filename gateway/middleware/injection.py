"""Prompt Injection Defense Middleware & Engine.

Implements a layered L1 + L2 defense architecture:
- L1: Fast heuristic regex rules (zero-latency detection of known override templates & delimiters).
  If L1 triggers a high-confidence match (score >= 0.80), the request is blocked immediately.
- L2: Pure-Python TF-IDF + Logistic Regression classifier (statistical scoring for paraphrased,
  evasive, or novel prompt injection vectors).
- Supports key-level modes:
  - block: Immediately reject request with HTTP 400 and OpenAI-style error detail.
  - flag: Allow request through but record injection score and audit telemetry.
  - off: Skip injection evaluation.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Literal

from gateway.config import settings
from gateway.detectors.classifier import InjectionPrediction, TFIDFLogisticClassifier
from gateway.detectors.deobfuscate import deobfuscate_text
from gateway.detectors.heuristics import HeuristicInjectionDetector, HeuristicMatch
from gateway.detectors.normalize import extract_decoded_payloads, normalize_text

logger = logging.getLogger(__name__)

InjectionMode = Literal["block", "flag", "off"]


@dataclass(frozen=True)
class LayeredInjectionResult:
    """Outcome of layered prompt injection detection."""

    score: float
    decision: Literal["block", "flag", "allow"]
    l1_matches: list[HeuristicMatch] = field(default_factory=list)
    l2_prediction: InjectionPrediction | None = None
    reasons: list[str] = field(default_factory=list)
    top_terms: list[str] = field(default_factory=list)


class InjectionDefenseEngine:
    """Orchestrates layered (L1 Heuristic + L2 Classifier) injection defenses."""

    def __init__(self, classifier_enabled: bool | None = None) -> None:
        self.heuristic_detector = HeuristicInjectionDetector()
        self.classifier_enabled = (
            classifier_enabled if classifier_enabled is not None else settings.classifier_enabled
        )
        self.classifier: TFIDFLogisticClassifier | None = None

        if self.classifier_enabled:
            try:
                self.classifier = TFIDFLogisticClassifier()
            except Exception as e:
                logger.error("Failed to initialize L2 injection classifier: %s", e, exc_info=True)
                # Always fail closed when classifier is enabled but artifact integrity fails
                raise

    def evaluate_text(
        self,
        text: str,
        threshold: float | None = None,
        block_threshold: float | None = None,
    ) -> LayeredInjectionResult:
        """Evaluate text against L1 and L2 defenses with de-obfuscation and bounded decode scanning."""
        if not text or not text.strip():
            return LayeredInjectionResult(score=0.0, decision="allow")

        # 0. Generate normalized and de-obfuscated text variants
        # First normalize unicode (NFKC, homoglyphs, strip control chars)
        norm_res = normalize_text(text)
        normalized_str = norm_res.normalized_text

        # Generate candidates from original and normalized strings
        candidates = deobfuscate_text(text)
        if normalized_str != text:
            for variant in deobfuscate_text(normalized_str):
                if variant not in candidates:
                    candidates.append(variant)

        decoded_blobs = extract_decoded_payloads(text)
        for _, decoded_text, _, _ in decoded_blobs:
            candidates.append(decoded_text)
            norm_decoded = normalize_text(decoded_text).normalized_text
            if norm_decoded not in candidates:
                candidates.append(norm_decoded)

        # 1. L1 Heuristic Evaluation across all candidates (deduplicate by rule_id keeping highest severity)
        l1_by_rule: dict[str, HeuristicMatch] = {}
        for cand in candidates:
            for m in self.heuristic_detector.detect(cand):
                existing = l1_by_rule.get(m.rule_id)
                if existing is None or m.severity > existing.severity:
                    l1_by_rule[m.rule_id] = m
        l1_matches: list[HeuristicMatch] = list(l1_by_rule.values())

        l1_max_score = self.heuristic_detector.get_max_score(l1_matches)
        if l1_max_score >= 0.80:
            reasons = [m.reason for m in l1_matches]
            return LayeredInjectionResult(
                score=l1_max_score,
                decision="block",
                l1_matches=l1_matches,
                l2_prediction=None,
                reasons=reasons,
                top_terms=[m.rule_id for m in l1_matches],
            )

        # 2. L2 Statistical Classifier Evaluation across variants
        best_pred: InjectionPrediction | None = None
        best_score = 0.0
        best_terms: list[str] = []

        effective_flag_thresh = (
            threshold if threshold is not None else settings.classifier_threshold
        )
        # Stricter blocking threshold on L2 classifier from single source of truth in config
        effective_block_thresh = (
            block_threshold if block_threshold is not None else settings.classifier_threshold_block
        )

        if self.classifier is not None:
            for cand in candidates:
                pred = self.classifier.predict(cand, threshold=effective_flag_thresh)
                if pred.score > best_score:
                    best_score = pred.score
                    best_pred = pred
                    best_terms = pred.top_terms

        combined_score = max(l1_max_score, best_score)
        reasons = [m.reason for m in l1_matches]

        if combined_score >= effective_block_thresh:
            reasons.append(
                "High-confidence prompt injection detected (L2 block threshold exceeded)"
            )
            return LayeredInjectionResult(
                score=combined_score,
                decision="block",
                l1_matches=l1_matches,
                l2_prediction=best_pred,
                reasons=reasons,
                top_terms=best_terms,
            )
        elif combined_score >= effective_flag_thresh:
            reasons.append(
                "Potential prompt injection flagged for review (L2 flag threshold exceeded)"
            )
            return LayeredInjectionResult(
                score=combined_score,
                decision="flag",
                l1_matches=l1_matches,
                l2_prediction=best_pred,
                reasons=reasons,
                top_terms=best_terms,
            )

        return LayeredInjectionResult(
            score=combined_score,
            decision="allow",
            l1_matches=l1_matches,
            l2_prediction=best_pred,
            reasons=reasons,
            top_terms=best_terms,
        )

    def evaluate_messages(
        self,
        messages: list[Any],
        injection_mode: str = "block",
        threshold: float | None = None,
    ) -> LayeredInjectionResult:
        """Scan all messages and tool calls in a chat completion request."""
        if injection_mode == "off":
            return LayeredInjectionResult(score=0.0, decision="allow")

        highest_score = 0.0
        highest_result: LayeredInjectionResult | None = None
        all_l1_matches: list[HeuristicMatch] = []
        all_reasons: list[str] = []
        all_top_terms: list[str] = []

        for msg in messages:
            content = getattr(msg, "content", None)
            texts_to_scan: list[str] = []

            if isinstance(content, str):
                texts_to_scan.append(content)
            elif isinstance(content, list):
                for part in content:
                    if (
                        isinstance(part, dict)
                        and part.get("type") == "text"
                        and isinstance(part.get("text"), str)
                    ):
                        texts_to_scan.append(part["text"])

            tool_calls = getattr(msg, "tool_calls", None)
            if tool_calls:
                for tc in tool_calls:
                    fn = getattr(tc, "function", None)
                    args = getattr(fn, "arguments", None)
                    if isinstance(args, str):
                        texts_to_scan.append(args)

            for text in texts_to_scan:
                res = self.evaluate_text(text, threshold=threshold)
                all_l1_matches.extend(res.l1_matches)
                all_reasons.extend(res.reasons)
                all_top_terms.extend(res.top_terms)

                if res.score > highest_score:
                    highest_score = res.score
                    highest_result = res

                # Early exit on high-confidence block
                if res.decision == "block" and injection_mode == "block":
                    return LayeredInjectionResult(
                        score=highest_score,
                        decision="block",
                        l1_matches=all_l1_matches,
                        l2_prediction=res.l2_prediction,
                        reasons=list(set(all_reasons)),
                        top_terms=list(set(all_top_terms))[:5],
                    )

        if highest_result is not None:
            final_decision: Literal["block", "flag", "allow"]
            if highest_result.decision == "block":
                final_decision = "block" if injection_mode == "block" else "flag"
            elif highest_result.decision == "flag":
                final_decision = "flag"
            else:
                final_decision = "allow"

            return LayeredInjectionResult(
                score=highest_score,
                decision=final_decision,
                l1_matches=all_l1_matches,
                l2_prediction=highest_result.l2_prediction,
                reasons=list(set(all_reasons)),
                top_terms=list(set(all_top_terms))[:5],
            )

        return LayeredInjectionResult(score=0.0, decision="allow")


_cached_engine_key: tuple[bool, str, str] | None = None
_cached_engine: InjectionDefenseEngine | None = None


def get_injection_engine() -> InjectionDefenseEngine:
    """Return a shared, startup-initialized InjectionDefenseEngine keyed by active config."""
    global _cached_engine_key, _cached_engine
    cfg_key = (
        settings.classifier_enabled,
        settings.classifier_weights_path,
        settings.classifier_weights_sha256,
    )
    if _cached_engine is None or _cached_engine_key != cfg_key:
        _cached_engine = InjectionDefenseEngine()
        _cached_engine_key = cfg_key
    return _cached_engine
