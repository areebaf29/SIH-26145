import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from nexguard.api import create_app


@pytest.fixture(autouse=True)
def clear_ingestion_settings(monkeypatch):
    monkeypatch.delenv("NEXGUARD_DATABASE_URL", raising=False)
    monkeypatch.delenv("NEXGUARD_INGEST_CREDENTIALS_FILE", raising=False)


def test_liveness_and_disabled_docs(monkeypatch):
    monkeypatch.delenv("NEXGUARD_ENABLE_API_DOCS", raising=False)
    with TestClient(create_app()) as client:
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404
        assert client.post("/v1/telemetry/endpoint").status_code == 404


def test_docs_can_be_enabled(monkeypatch):
    monkeypatch.setenv("NEXGUARD_ENABLE_API_DOCS", "true")
    with TestClient(create_app()) as client:
        assert client.get("/docs").status_code == 200
        assert "/healthz" in client.get("/openapi.json").json()["paths"]


def test_invalid_configuration_fails_startup(monkeypatch):
    monkeypatch.setenv("NEXGUARD_ENABLE_API_DOCS", "invalid")
    with pytest.raises(ValidationError, match="enable_api_docs"):
        create_app()


def test_ingestion_requires_complete_configuration(monkeypatch):
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", "postgresql+psycopg://localhost/nexguard")
    monkeypatch.delenv("NEXGUARD_INGEST_CREDENTIALS_FILE", raising=False)
    with pytest.raises(ValueError, match="configure .* together"):
        create_app()


def test_invalid_credentials_fail_closed(monkeypatch, tmp_path):
    source = tmp_path / "credentials.json"
    source.write_text("[]", encoding="utf-8")
    monkeypatch.setenv("NEXGUARD_DATABASE_URL", "postgresql+psycopg://localhost/nexguard")
    monkeypatch.setenv("NEXGUARD_INGEST_CREDENTIALS_FILE", str(source))
    with pytest.raises(ValueError, match="invalid ingestion credentials file"):
        create_app()
