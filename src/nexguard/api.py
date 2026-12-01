"""API entry point for the monitoring enclave."""

from typing import Literal

from fastapi import FastAPI

from nexguard.config import Settings


def create_app() -> FastAPI:
    settings = Settings()
    app = FastAPI(
        title="NexGuard AI",
        docs_url="/docs" if settings.enable_api_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_api_docs else None,
    )

    @app.get("/healthz", tags=["health"])
    def health() -> dict[str, Literal["ok"]]:
        """Report process liveness."""
        return {"status": "ok"}

    return app
