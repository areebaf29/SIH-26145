"""API entry point for the monitoring enclave."""

from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI

from nexguard.config import Settings
from nexguard.database import database_engine, postgres_url
from nexguard.ingestion import ingest_router, load_credentials


def create_app() -> FastAPI:
    settings = Settings()
    if (settings.database_url is None) != (settings.ingest_credentials_file is None):
        raise ValueError("configure NEXGUARD_DATABASE_URL and NEXGUARD_INGEST_CREDENTIALS_FILE together")

    engine = None
    credentials = {}
    if settings.database_url is not None and settings.ingest_credentials_file is not None:
        credentials = load_credentials(settings.ingest_credentials_file)
        engine = database_engine(postgres_url(settings.database_url.get_secret_value()))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            if engine is not None:
                engine.dispose()

    app = FastAPI(
        title="NexGuard AI",
        docs_url="/docs" if settings.enable_api_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.enable_api_docs else None,
        lifespan=lifespan,
    )

    @app.get("/healthz", tags=["health"])
    def health() -> dict[str, Literal["ok"]]:
        """Report process liveness."""
        return {"status": "ok"}

    if engine is not None:
        app.include_router(ingest_router(engine, credentials))

    return app
