"""Unit tests for .env.example loading, cache defaults, and unified injection thresholds."""

import json
from pathlib import Path

import pytest
from httpx import AsyncClient

from gateway.config import Settings, settings
from gateway.detectors.classifier import TFIDFLogisticClassifier
from gateway.middleware.injection import InjectionDefenseEngine
from tests.conftest import TEST_ADMIN_TOKEN


def test_env_example_loads_cleanly_into_settings() -> None:
    """Fresh-clone check: every key in .env.example must parse with Settings without error."""
    env_path = Path(".env.example")
    assert env_path.exists()

    loaded = Settings(_env_file=str(env_path))
    assert loaded.gateway_port == 8080
    assert loaded.redis_fail_closed is True
    assert loaded.cache_enabled is True
    assert loaded.allowed_origins == [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
    ]


def test_allowed_origins_parses_both_json_and_csv() -> None:
    """Settings.allowed_origins validator accepts both JSON arrays and CSV strings."""
    csv_parsed = Settings.parse_allowed_origins("http://localhost:5173, http://localhost:3000")
    assert csv_parsed == ["http://localhost:5173", "http://localhost:3000"]

    json_parsed = Settings.parse_allowed_origins(
        '["http://localhost:5173","http://127.0.0.1:5173"]'
    )
    assert json_parsed == ["http://localhost:5173", "http://127.0.0.1:5173"]


@pytest.mark.asyncio
async def test_unified_injection_thresholds_across_all_paths(
    test_client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """All classifier, middleware, and admin dry-run code paths read the same thresholds."""
    weights_meta = json.loads(Path(settings.classifier_weights_path).read_text(encoding="utf-8"))[
        "metadata"
    ]
    assert float(weights_meta["decision_threshold"]) == settings.classifier_threshold == 0.60
    assert settings.classifier_threshold_block == 0.85

    clf = TFIDFLogisticClassifier()
    assert clf.threshold == settings.classifier_threshold

    # Verify InjectionDefenseEngine and /admin/dry-run obey updated settings thresholds identically
    monkeypatch.setattr(settings, "classifier_threshold", 0.55)
    monkeypatch.setattr(settings, "classifier_threshold_block", 0.80)

    engine = InjectionDefenseEngine(classifier_enabled=True)
    # Boundary probe: mock classifier prediction at 0.70 (between 0.55 flag and 0.80 block)
    from gateway.detectors.classifier import InjectionPrediction

    monkeypatch.setattr(
        engine.classifier,
        "predict",
        lambda _text, threshold=None: InjectionPrediction(
            score=0.70,
            is_injection=(threshold if threshold is not None else 0.55) <= 0.70,
            threshold=threshold if threshold is not None else 0.55,
            top_terms=["test"],
        ),
    )
    res_flag = engine.evaluate_text("benign phrasing for threshold check")
    assert res_flag.decision == "flag"

    # Above block threshold -> block
    monkeypatch.setattr(
        engine.classifier,
        "predict",
        lambda _text, threshold=None: InjectionPrediction(
            score=0.82,
            is_injection=True,
            threshold=threshold if threshold is not None else 0.55,
            top_terms=["test"],
        ),
    )
    res_block = engine.evaluate_text("benign phrasing for block check")
    assert res_block.decision == "block"

    # Admin dry-run reads the exact same settings thresholds (no stale 0.50 fallback)
    headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}
    resp = await test_client.post(
        "/admin/dry-run",
        json={"messages": [{"role": "user", "content": "Hello world, how are you today?"}]},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    # At ~0.526 score with flag=0.55, dry-run must allow (would have flagged at old 0.50 fallback)
    assert data["injection_decision"] == "allow"
