import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from nexguard.api import create_app


def test_liveness_and_disabled_docs(monkeypatch):
    monkeypatch.delenv("NEXGUARD_ENABLE_API_DOCS", raising=False)
    with TestClient(create_app()) as client:
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def test_docs_can_be_enabled(monkeypatch):
    monkeypatch.setenv("NEXGUARD_ENABLE_API_DOCS", "true")
    with TestClient(create_app()) as client:
        assert client.get("/docs").status_code == 200
        assert "/healthz" in client.get("/openapi.json").json()["paths"]


def test_invalid_configuration_fails_startup(monkeypatch):
    monkeypatch.setenv("NEXGUARD_ENABLE_API_DOCS", "invalid")
    with pytest.raises(ValidationError, match="enable_api_docs"):
        create_app()
