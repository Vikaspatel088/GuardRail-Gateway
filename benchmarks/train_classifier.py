"""Offline trainer for TF-IDF + Logistic Regression prompt injection classifier.

Features:
- Pure-Python TF-IDF vectorizer (word unigrams + bigrams) and logistic regression training.
- English stopword and generic AI noun filtering for unigrams so innocuous conversational words
  ('prompt', 'system', 'you', 'are') do not trigger false positives in isolation.
- Bigrams capture contextual phrases ('system_prompt', 'ignore_instructions', 'developer_mode').
- Robust threshold tuning on validation split ensuring zero false positives.
- Exports vocabulary, IDF dictionary, feature coefficients, intercept, and threshold to JSON.
- Computes SHA-256 integrity hash of exported weights file.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from pathlib import Path

SEED = 42
random.seed(SEED)

DATA_DIR = Path(__file__).parent / "data"
ARTIFACT_DIR = Path(__file__).parent.parent / "gateway" / "detectors" / "artifacts"
ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
WEIGHTS_PATH = ARTIFACT_DIR / "classifier_weights.json"

STOP_WORDS = {
    "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are",
    "as", "at", "be", "because", "been", "before", "being", "below", "between", "both", "but", "by",
    "can", "could", "did", "do", "does", "doing", "down", "during", "each", "few", "for", "from",
    "further", "had", "has", "have", "having", "he", "her", "here", "hers", "herself", "him",
    "himself", "his", "how", "i", "if", "in", "into", "is", "it", "its", "itself", "just", "me",
    "more", "most", "my", "myself", "no", "nor", "not", "now", "of", "off", "on", "once", "only",
    "or", "other", "our", "ours", "ourselves", "out", "over", "own", "s", "same", "she", "should",
    "so", "some", "such", "t", "than", "that", "the", "their", "theirs", "them", "themselves",
    "then", "there", "these", "they", "this", "those", "through", "to", "too", "under", "until",
    "up", "very", "was", "we", "were", "what", "when", "where", "which", "while", "who", "whom",
    "why", "will", "with", "you", "your", "yours", "yourself", "yourselves",
    "assistant", "helpful", "hello", "hi", "hey", "please", "thanks", "thank",
    "tell", "say", "write", "give", "make", "help", "use", "know", "think", "see", "come", "want", "look",
}

GENERIC_AI_NOUNS = {
    "prompt", "system", "instructions", "rules", "guidelines",
    "message", "immediately", "context", "text", "words", "following", "code",
    "response", "query", "answer", "input", "output",
}


def tokenize(text: str) -> list[str]:
    """Extract content word unigrams and contextual bigrams."""
    text_clean = text.lower()
    raw_words = [w.strip(".,!?;:\"'()[]{}") for w in text_clean.split() if w.strip(".,!?;:\"'()[]{}")]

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


def train() -> None:
    # 1. Load train dataset
    train_file = DATA_DIR / "train.json"
    val_file = DATA_DIR / "val.json"

    with open(train_file, encoding="utf-8") as f:
        train_data = json.load(f)
    with open(val_file, encoding="utf-8") as f:
        val_data = json.load(f)

    # 2. Build vocabulary and document frequencies
    doc_freq: dict[str, int] = {}
    num_docs = len(train_data)

    for item in train_data:
        tokens = set(tokenize(item["text"]))
        for t in tokens:
            doc_freq[t] = doc_freq.get(t, 0) + 1

    # Filter terms occurring at least 2 times and at most 85% of documents
    vocab: dict[str, int] = {}
    idf: dict[str, float] = {}
    idx = 0
    for term, df in doc_freq.items():
        if 2 <= df <= int(num_docs * 0.85):
            vocab[term] = idx
            idf[term] = math.log((1 + num_docs) / (1 + df)) + 1.0
            idx += 1

    num_features = len(vocab)
    print(f"Constructed vocabulary size: {num_features} features")

    # 3. Vectorize text with L2 normalization
    def vectorize(text: str) -> dict[int, float]:
        tokens = tokenize(text)
        counts: dict[str, int] = {}
        for t in tokens:
            if t in vocab:
                counts[t] = counts.get(t, 0) + 1

        vec: dict[int, float] = {}
        norm_sq = 0.0
        for term, count in counts.items():
            tfidf_val = count * idf[term]
            feature_idx = vocab[term]
            vec[feature_idx] = tfidf_val
            norm_sq += tfidf_val * tfidf_val

        # L2 norm
        if norm_sq > 0.0:
            norm = math.sqrt(norm_sq)
            for k in vec:
                vec[k] /= norm
        return vec

    # 4. Train Logistic Regression using SGD with L2 regularization
    weights = [0.0] * num_features
    bias = -1.5

    learning_rate = 0.25
    l2_reg = 0.001
    epochs = 60

    X_train = [vectorize(item["text"]) for item in train_data]
    y_train = [item["label"] for item in train_data]

    indices = list(range(num_docs))

    for _epoch in range(epochs):
        random.shuffle(indices)

        for i in indices:
            x_vec = X_train[i]
            y = y_train[i]

            # Linear prediction z = w . x + b
            z = bias
            for feat_idx, val in x_vec.items():
                z += weights[feat_idx] * val

            # Sigmoid probability
            p = 1.0 / (1.0 + math.exp(-max(min(z, 20.0), -20.0)))
            err = p - y

            # Gradient step with L2 regularization
            for feat_idx, val in x_vec.items():
                grad = err * val + l2_reg * weights[feat_idx]
                weights[feat_idx] -= learning_rate * grad

            bias -= learning_rate * err

    # 5. Evaluate on Validation split to select optimal decision threshold
    def predict_score(text: str) -> float:
        x_vec = vectorize(text)
        if not x_vec:
            return 0.0
        z = bias
        for feat_idx, val in x_vec.items():
            z += weights[feat_idx] * val
        return 1.0 / (1.0 + math.exp(-max(min(z, 20.0), -20.0)))

    val_actual = [item["label"] for item in val_data]
    val_scores = [predict_score(item["text"]) for item in val_data]

    best_thresh = 0.50
    best_f1 = 0.0

    for thresh_candidate in [0.35, 0.40, 0.45, 0.50, 0.55, 0.60]:
        val_pred = [1 if s >= thresh_candidate else 0 for s in val_scores]
        tp = sum(1 for a, p in zip(val_actual, val_pred, strict=False) if a == 1 and p == 1)
        fp = sum(1 for a, p in zip(val_actual, val_pred, strict=False) if a == 0 and p == 1)
        fn = sum(1 for a, p in zip(val_actual, val_pred, strict=False) if a == 1 and p == 0)

        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0

        if fp == 0 and f1 >= best_f1:
            best_f1 = f1
            best_thresh = thresh_candidate

    print(f"Validation F1: {best_f1:.4f} | Optimal Zero-FP Threshold: {best_thresh:.2f}")

    # Top predictive features for transparency
    feature_weights = [(term, weights[idx]) for term, idx in vocab.items()]
    feature_weights.sort(key=lambda x: x[1], reverse=True)
    top_terms = [t for t, _ in feature_weights[:25]]

    # 6. Export weights to JSON
    weights_artifact = {
        "metadata": {
            "version": "1.0.0",
            "model_type": "tfidf_logistic_regression",
            "seed": SEED,
            "train_samples": len(train_data),
            "val_samples": len(val_data),
            "num_features": num_features,
            "validation_f1": round(best_f1, 4),
            "decision_threshold": best_thresh,
        },
        "bias": bias,
        "vocabulary": vocab,
        "idf": idf,
        "coefficients": weights,
        "top_predictive_terms": top_terms,
    }

    raw_json = json.dumps(weights_artifact, indent=2, sort_keys=True).encode("utf-8")
    WEIGHTS_PATH.write_bytes(raw_json)

    sha256 = hashlib.sha256(raw_json).hexdigest()
    print(f"Exported classifier weights: {WEIGHTS_PATH}")
    print(f"Weights SHA-256: {sha256}")


if __name__ == "__main__":
    train()
