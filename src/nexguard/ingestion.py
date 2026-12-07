"""Authenticated, source-scoped ingestion of versioned sensor and endpoint events."""

from hashlib import sha256
from logging import getLogger
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from nexguard.database import BatchConflict, store_batch
from nexguard.events import AuthenticationFailureEvent, EndpointMetricsEvent, NetworkFlowEvent

MAX_BATCH_EVENTS = 200
MAX_BATCH_BYTES = 256 * 1024
_MAX_CREDENTIAL_FILE_BYTES = 1024 * 1024
_LOG = getLogger(__name__)
_bearer = HTTPBearer(auto_error=False)


class SourceCredential(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    origin: Literal["endpoint_agent", "passive_sensor", "pcap_replay"]
    organization_id: UUID
    site_id: UUID
    source_id: UUID
    token_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]

    @property
    def path(self) -> Literal["endpoint", "passive"]:
        return "endpoint" if self.origin == "endpoint_agent" else "passive"

    def allows(self, event: AuthenticationFailureEvent | EndpointMetricsEvent | NetworkFlowEvent) -> bool:
        return (event.organization_id, event.site_id, event.source_id, event.origin) == (
            self.organization_id, self.site_id, self.source_id, self.origin,
        )


class EndpointBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: Annotated[list[EndpointMetricsEvent | AuthenticationFailureEvent], Field(min_length=1, max_length=MAX_BATCH_EVENTS)]


class PassiveBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: Annotated[list[NetworkFlowEvent], Field(min_length=1, max_length=MAX_BATCH_EVENTS)]


def load_credentials(path: Path) -> dict[str, SourceCredential]:
    try:
        with path.open("rb") as file:
            content = file.read(_MAX_CREDENTIAL_FILE_BYTES + 1)
        if len(content) > _MAX_CREDENTIAL_FILE_BYTES:
            raise ValueError
        credentials = TypeAdapter(list[SourceCredential]).validate_json(content)
        by_digest = {item.token_sha256: item for item in credentials}
        if not credentials or len(by_digest) != len(credentials):
            raise ValueError
    except (OSError, ValueError):
        raise ValueError("invalid ingestion credentials file; provide unique digests and source scopes") from None
    return by_digest


async def _read_body(request: Request) -> bytearray:
    content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="expected application/json")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BATCH_BYTES:
            raise HTTPException(status_code=413, detail="batch exceeds size limit")
        body.extend(chunk)
    return body


def ingest_router(engine: Engine, credentials: dict[str, SourceCredential]) -> APIRouter:
    router = APIRouter(prefix="/v1/telemetry", tags=["telemetry"])
    Bearer = Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]

    async def accept(
        request: Request,
        authorization: HTTPAuthorizationCredentials | None,
        path: Literal["endpoint", "passive"],
        batch_schema: type[EndpointBatch] | type[PassiveBatch],
    ) -> Response:
        if authorization is None or len(authorization.credentials) > 4096:
            raise HTTPException(status_code=401, detail="valid bearer token required",
                                headers={"WWW-Authenticate": "Bearer"})
        digest = sha256(authorization.credentials.encode()).hexdigest()
        principal = credentials.get(digest)
        if principal is None:
            raise HTTPException(status_code=401, detail="valid bearer token required",
                                headers={"WWW-Authenticate": "Bearer"})
        if principal.path != path:
            raise HTTPException(status_code=403, detail="credential does not authorize this ingestion path")
        body = await _read_body(request)
        try:
            batch = batch_schema.model_validate_json(body)
        except ValidationError:
            raise HTTPException(status_code=422, detail="invalid telemetry batch") from None
        if any(not principal.allows(event) for event in batch.events):
            raise HTTPException(status_code=403, detail="event scope or origin does not match the credential")
        try:
            await run_in_threadpool(store_batch, engine, batch.events)
        except BatchConflict:
            raise HTTPException(status_code=409, detail="event ID reused for a different payload") from None
        except SQLAlchemyError:
            _LOG.warning("telemetry storage unavailable")
            raise HTTPException(status_code=503, detail="telemetry storage unavailable") from None
        return Response(status_code=204)

    @router.post("/endpoint", status_code=204)
    async def endpoint(request: Request, authorization: Bearer) -> Response:
        """Ingest endpoint metrics with a credential issued to the endpoint source."""
        return await accept(request, authorization, "endpoint", EndpointBatch)

    @router.post("/passive", status_code=204)
    async def passive(request: Request, authorization: Bearer) -> Response:
        """Ingest versioned flow summaries from an enclave-side receiver or approved replay."""
        return await accept(request, authorization, "passive", PassiveBatch)

    return router
