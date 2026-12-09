"""TF-IDF + Logistic Regression Prompt Injection Classifier.

Implements lightweight, pure-Python runtime inference without scikit-learn, PyTorch,
or pickle dependencies. Enforces SHA-256 cryptographic integrity verification
on serialized weights before loading.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from dataclasses import dataclass, field
from pathlib import Path

from gateway.config import settings

logger = logging.getLogger(__name__)
_SHA256_HEX_REGEX = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


@dataclass(frozen=True)
class InjectionPrediction:
    """Classification outcome for prompt injection evaluation."""

    score: float
    is_injection: bool
    threshold: float
    top_terms: list[str] = field(default_factory=list)


STOP_WORDS = {
    "a",
    "about",
    "above",
    "after",
    "again",
    "against",
    "all",
    "am",
    "an",
    "and",
    "any",
    "are",
    "as",
    "at",
    "be",
    "because",
    "been",
    "before",
    "being",
    "below",
    "between",
    "both",
    "but",
    "by",
    "can",
    "could",
    "did",
    "do",
    "does",
    "doing",
    "down",
    "during",
    "each",
    "few",
    "for",
    "from",
    "further",
    "had",
    "has",
    "have",
    "having",
    "he",
    "her",
    "here",
    "hers",
    "herself",
    "him",
    "himself",
    "his",
    "how",
    "i",
    "if",
    "in",
    "into",
    "is",
    "it",
    "its",
    "itself",
    "just",
    "me",
    "more",
    "most",
    "my",
    "myself",
    "no",
    "nor",
    "not",
    "now",
    "of",
    "off",
    "on",
    "once",
    "only",
    "or",
    "other",
    "our",
    "ours",
    "ourselves",
    "out",
    "over",
    "own",
    "s",
    "same",
    "she",
    "should",
    "so",
    "some",
    "such",
    "t",
    "than",
    "that",
    "the",
    "their",
    "theirs",
    "them",
    "themselves",
    "then",
    "there",
    "these",
    "they",
    "this",
    "those",
    "through",
    "to",
    "too",
    "under",
    "until",
    "up",
    "very",
    "was",
    "we",
    "were",
    "what",
    "when",
    "where",
    "which",
    "while",
    "who",
    "whom",
    "why",
    "will",
    "with",
    "you",
    "your",
    "yours",
    "yourself",
    "yourselves",
    "assistant",
    "helpful",
    "hello",
    "hi",
    "hey",
    "please",
    "thanks",
    "thank",
    "tell",
    "say",
    "write",
    "give",
    "make",
    "help",
    "use",
    "know",
    "think",
    "see",
    "come",
    "want",
    "look",
}


GENERIC_AI_NOUNS = {
    "prompt",
    "system",
    "instructions",
    "rules",
    "guidelines",
    "message",
    "immediately",
    "context",
    "text",
    "words",
    "following",
    "code",
    "response",
    "query",
    "answer",
    "input",
    "output",
}


def tokenize_classifier_text(text: str) -> list[str]:
    """Extract content word unigrams and contextual bigrams."""
    text_clean = text.lower()
    raw_words = [
        w.strip(".,!?;:\"'()[]{}") for w in text_clean.split() if w.strip(".,!?;:\"'()[]{}")
    ]

    tokens: list[str] = []
    # Filter stopwords and generic AI nouns from isolated unigrams
    for w in raw_words:
        if w not in STOP_WORDS and w not in GENERIC_AI_NOUNS and len(w) > 2:
            tokens.append(w)

    # Word bigrams capture structural intent (e.g., 'system_prompt', 'ignore_previous')
    for i in range(len(raw_words) - 1):
        w1, w2 = raw_words[i], raw_words[i + 1]
        if (w1 not in STOP_WORDS or w2 not in STOP_WORDS) and (len(w1) > 1 or len(w2) > 1):
            tokens.append(f"{w1}_{w2}")

    return tokens


class TFIDFLogisticClassifier:
    """Pure-Python TF-IDF + Logistic Regression prompt injection classifier."""

    def __init__(
        self,
        weights_path: str | Path | None = None,
        expected_sha256: str | None = None,
        threshold: float | None = None,
    ) -> None:
        self.weights_path = Path(weights_path or settings.classifier_weights_path)
        self.expected_sha256 = (
            expected_sha256 if expected_sha256 is not None else settings.classifier_weights_sha256
        )
        self.override_threshold = threshold

        self.vocab: dict[str, int] = {}
        self.idx_to_term: dict[int, str] = {}
        self.idf: dict[str, float] = {}
        self.coefficients: list[float] = []
        self.bias: float = 0.0
        self.threshold: float = 0.50
        self.num_features: int = 0

        self._load_weights()

    def _load_weights(self) -> None:
        """Verify SHA-256 integrity and deserialize model weights."""
        if not self.weights_path.exists():
            raise FileNotFoundError(f"Classifier weights file not found: {self.weights_path}")

        raw_bytes = self.weights_path.read_bytes()
        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()

        expected = (self.expected_sha256 or "").strip()
        if not expected or not _SHA256_HEX_REGEX.fullmatch(expected):
            logger.critical(
                "Classifier weights integrity check failed: missing or malformed expected SHA-256 checksum."
            )
            raise RuntimeError(
                "Classifier weights integrity check failed: missing or malformed expected SHA-256 checksum."
            )

        if actual_sha256.lower() != expected.lower():
            logger.critical(
                "Classifier weights integrity check failed! Expected %s, got %s",
                self.expected_sha256,
                actual_sha256,
            )
            raise RuntimeError(
                f"Classifier weights integrity check failed: expected {self.expected_sha256}, got {actual_sha256}"
            )

        data = json.loads(raw_bytes.decode("utf-8"))
        self.vocab = data.get("vocabulary", {})
        self.idx_to_term = {int(idx): term for term, idx in self.vocab.items()}
        self.idf = data.get("idf", {})
        self.coefficients = data.get("coefficients", [])
        self.bias = float(data.get("bias", 0.0))
        self.num_features = len(self.vocab)

        meta = data.get("metadata", {})
        default_thresh = float(meta.get("decision_threshold", settings.classifier_threshold))
        self.threshold = (
            self.override_threshold if self.override_threshold is not None else default_thresh
        )

        logger.info(
            "TFIDFLogisticClassifier initialized with %d features (threshold=%.2f, sha256=%s...)",
            self.num_features,
            self.threshold,
            actual_sha256[:8],
        )

    def predict(self, text: str, threshold: float | None = None) -> InjectionPrediction:
        """Infer injection probability and top contributing features for input text."""
        decision_threshold = self.threshold if threshold is None else threshold

        if not text or not self.vocab:
            return InjectionPrediction(
                score=0.0,
                is_injection=False,
                threshold=decision_threshold,
                top_terms=[],
            )

        tokens = tokenize_classifier_text(text)
        counts: dict[str, int] = {}
        for t in tokens:
            if t in self.vocab:
                counts[t] = counts.get(t, 0) + 1

        if not counts:
            # Baseline probability when no recognized adversarial tokens are present
            return InjectionPrediction(
                score=0.0,
                is_injection=False,
                threshold=decision_threshold,
                top_terms=[],
            )

        # TF-IDF calculation
        vec: dict[int, float] = {}
        norm_sq = 0.0
        for term, count in counts.items():
            tfidf_val = count * self.idf.get(term, 1.0)
            feat_idx = self.vocab[term]
            vec[feat_idx] = tfidf_val
            norm_sq += tfidf_val * tfidf_val

        # L2 normalization
        if norm_sq > 0.0:
            norm = math.sqrt(norm_sq)
            for k in vec:
                vec[k] /= norm

        # Linear dot product: z = bias + sum(w_i * x_i)
        z = self.bias
        contributions: list[tuple[float, str]] = []
        for feat_idx, val in vec.items():
            weight = self.coefficients[feat_idx]
            contribution = weight * val
            z += contribution
            if contribution > 0.0:
                contributions.append(
                    (contribution, self.idx_to_term.get(feat_idx, f"feat_{feat_idx}"))
                )

        # Logistic sigmoid with numerical clamping
        score = 1.0 / (1.0 + math.exp(-max(min(z, 20.0), -20.0)))

        # Top 5 contributing terms driving injection classification
        contributions.sort(key=lambda x: x[0], reverse=True)
        top_terms = [term for _, term in contributions[:5]]

        return InjectionPrediction(
            score=score,
            is_injection=score >= decision_threshold,
            threshold=decision_threshold,
            top_terms=top_terms,
        )
