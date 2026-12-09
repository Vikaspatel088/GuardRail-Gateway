"""Test that verifies strict alignment between docs/API_CONTRACT.md and gateway.main.app."""

import re
from pathlib import Path

from gateway.main import app

CONTRACT_PATH = Path(__file__).resolve().parent.parent.parent / "docs" / "API_CONTRACT.md"


def get_actual_app_routes() -> set[tuple[str, str]]:
    """Extract all active (method, path) tuples from the FastAPI application."""
    routes: set[tuple[str, str]] = set()

    for r in app.routes:
        if type(r).__name__ == "_IncludedRouter":
            orig = getattr(r, "original_router", None)
            if orig:
                for sub in orig.routes:
                    path = sub.path
                    for method in sub.methods:
                        routes.add((method.upper(), path))
        elif hasattr(r, "methods") and hasattr(r, "path"):
            path = r.path
            for method in r.methods:
                if method.upper() != "HEAD":  # Ignore HEAD which FastAPI adds automatically to GET
                    routes.add((method.upper(), path))

    return routes


def get_documented_contract_routes() -> set[tuple[str, str]]:
    """Parse documented routes from Section 2 table in docs/API_CONTRACT.md."""
    assert CONTRACT_PATH.exists(), f"Missing API contract at {CONTRACT_PATH}"
    content = CONTRACT_PATH.read_text(encoding="utf-8")

    routes: set[tuple[str, str]] = set()
    # Match markdown table rows: | `METHOD` | `PATH` | ...
    pattern = re.compile(r"\|\s*`([A-Z]+)`\s*\|\s*`([^`]+)`\s*\|")
    for match in pattern.finditer(content):
        method, path = match.group(1), match.group(2)
        routes.add((method, path))

    return routes


def test_api_contract_routes_alignment() -> None:
    """Verify that every route in the running app is documented and every contract route exists."""
    actual_routes = get_actual_app_routes()
    documented_routes = get_documented_contract_routes()

    missing_from_docs = actual_routes - documented_routes
    missing_from_code = documented_routes - actual_routes

    assert not missing_from_docs, (
        f"Routes in code but missing from docs/API_CONTRACT.md: {missing_from_docs}"
    )
    assert not missing_from_code, (
        f"Routes in docs/API_CONTRACT.md but missing from code: {missing_from_code}"
    )
