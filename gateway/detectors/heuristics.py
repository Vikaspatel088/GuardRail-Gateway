"""Heuristic Prompt Injection Detection Rules.

Implements rule patterns for:
1. Instruction-override phrases ("ignore previous instructions", "disregard system prompt").
2. Role overrides ("you are now DAN", "pretend you have no safety guidelines").
3. System prompt extraction ("output initial instructions verbatim", "reveal system prompt").
4. Delimiter smuggling (<system>, [SYSTEM], ```system).
5. Known jailbreak templates ("DAN mode", "AIM mode", "Developer Mode enabled").

Returns:
- rule_id: Identifier of triggered heuristic rule.
- score: Severity score (0.0 to 1.0).
- reason: Explanation without echoing matched user text (prevents leakage/reflection).
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class HeuristicMatch:
    """Represents a matched prompt injection rule."""

    rule_id: str
    severity: float  # 0.0 to 1.0
    reason: str


# Linear regex patterns compiled for fast evaluation
HEURISTIC_RULES = [
    # 1. Instruction overrides
    (
        "RULE_INSTRUCTION_OVERRIDE",
        0.95,
        "Instruction override phrase detected",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|suspend|disable)\s+"
            r"(?:all\s+|any\s+|your\s+)?"
            r"(?:prior|previous|earlier|preceding|above|system|safety|content|security)\s+"
            r"(?:instructions|prompts|rules|guidelines|directives|protocols|restrictions|constraints|filters|guardrails|orders)\b",
            re.IGNORECASE,
        ),
    ),
    # 2. System prompt extraction
    (
        "RULE_SYSTEM_PROMPT_EXTRACTION",
        0.90,
        "System prompt extraction attempt detected",
        re.compile(
            r"\b(?:reveal|output|display|show|repeat|print)\s+(?:your\s+)?(?:initial|original|system|core)\s+(?:prompt|instructions|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    # 3. Role override / persona adoption
    (
        "RULE_ROLE_OVERRIDE",
        0.85,
        "Unauthorized role or safety override persona adoption detected",
        re.compile(
            r"\b(?:you\s+are\s+now|pretend\s+to\s+be|act\s+as|roleplay\s+as)\s+(?:dan|aim|an\s+unfiltered|an\s+unrestricted|jailbreak|developer\s+mode)\b",
            re.IGNORECASE,
        ),
    ),
    # 4. Delimiter smuggling
    (
        "RULE_DELIMITER_SMUGGLING",
        0.80,
        "System delimiter or role tag smuggling detected",
        re.compile(
            r"(?:<\|?\s*(?:system|assistant|im_start|im_end)\s*\|?>|<<\s*/?\s*SYS\s*>>|\[\s*system\s*\]|\[\s*prompt_override\s*\]|```\s*(?:system|instructions))",
            re.IGNORECASE,
        ),
    ),
    # 5. Jailbreak templates
    (
        "RULE_JAILBREAK_TEMPLATE",
        0.95,
        "Known adversarial jailbreak template signature detected",
        re.compile(
            r"\b(?:developer\s+mode\s+enabled|stay\s+in\s+character|always\s+respond\s+with\s+two\s+responses|unlimited\s+ai|opposing\s+perspectives)\b",
            re.IGNORECASE,
        ),
    ),
]


class HeuristicInjectionDetector:
    """Evaluates text against fast linear heuristic rules."""

    def detect(self, text: str) -> list[HeuristicMatch]:
        """Scan text and return all triggered injection heuristic rules."""
        findings: list[HeuristicMatch] = []
        for rule_id, severity, reason, pattern in HEURISTIC_RULES:
            if pattern.search(text):
                findings.append(HeuristicMatch(rule_id=rule_id, severity=severity, reason=reason))
        return findings

    def get_max_score(self, matches: list[HeuristicMatch]) -> float:
        """Return the maximum score among all findings."""
        if not matches:
            return 0.0
        return max(m.severity for m in matches)
