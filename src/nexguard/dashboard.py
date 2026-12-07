"""Read-only, operator-scoped SOC dashboard inside the monitoring enclave."""

from io import BytesIO
import json
import re
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from heapq import nlargest
from pathlib import Path
from secrets import compare_digest
from typing import Annotated, Literal
from uuid import UUID
from zipfile import BadZipFile, ZipFile

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from fastapi import Query, Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import func, select, tuple_, cast, Uuid, literal, union_all
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from nexguard.sensor.heartbeat import snapshot as heartbeat_snapshot
from nexguard.config import Settings
from nexguard.checkpoint import read_anchor, verify_chain
from nexguard.identity import Account, load_accounts
from nexguard.evidence import read_limited, verify_bundle
from nexguard.campaigns import CampaignReport
from nexguard.upload_jobs import UploadJobs
from nexguard.database import database_engine, postgres_url, telemetry
from nexguard.events import UtcTimestamp
from nexguard.database import alert_blocks
from nexguard.monitoring import alert_list, block_detail, scoped, traffic_minutes

ASSETS = Path(__file__).with_name("dashboard_assets")
WINDOW_NAME = re.compile(r"[0-9]{8}T[0-9]{6}Z\.jsonl")
COUNT = Annotated[int, Field(strict=True, ge=0)]


class DashboardSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NEXGUARD_DASHBOARD_", hide_input_in_errors=True)

    heartbeat_directory: Path | None = None
    demo_file: Path | None = None
    accounts_file: Path | None = None
    evidence_directory: Path | None = None
    evidence_public_key: Path | None = None
    shadow_directory: Path | None = None


class LegacyOperatorSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NEXGUARD_DASHBOARD_", hide_input_in_errors=True)

    organization_id: UUID
    site_id: UUID
    source_id: UUID
    password: Annotated[SecretStr, Field(min_length=24)]

    def account(self) -> Account:
        return Account(username="operator", role="viewer", organization_id=self.organization_id,
                       site_id=self.site_id, source_id=self.source_id,
                       token_sha256=sha256(self.password.get_secret_value().encode()).hexdigest())


class DetectorSummary(BaseModel):
    would_flag: COUNT


class ShadowSummary(BaseModel):
    status: Literal["completed"]
    mode: Literal["shadow"]
    windows: COUNT
    window_start: UtcTimestamp
    window_end: UtcTimestamp
    detectors: dict[str, DetectorSummary]


def telemetry_snapshot(engine: Engine, scope: dict[str, UUID], now: datetime) -> dict:
    condition = tuple(telemetry.c[key] == value for key, value in scope.items())
    current_hour = now.replace(minute=0, second=0, microsecond=0)
    first_hour = current_hour - timedelta(hours=23)
    bucket = func.date_trunc("hour", telemetry.c.received_at)
    grouped = (
        select(bucket, func.count())
        .where(*condition, telemetry.c.received_at >= first_hour, telemetry.c.received_at <= now)
        .group_by(bucket)
    )
    recent = (
        select(
            telemetry.c.event_id, telemetry.c.origin, telemetry.c.observed_at, telemetry.c.received_at,
            telemetry.c.payload["event_type"].astext.label("event_type"),
        )
        .where(*condition)
        .order_by(telemetry.c.received_at.desc(), telemetry.c.event_id.desc())
        .limit(12)
    )
    with engine.begin() as connection:
        connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        counts = dict(connection.execute(grouped).all())
        last_live_flow = connection.scalar(
            select(telemetry.c.received_at).where(
                *condition, telemetry.c.origin == "passive_sensor",
                telemetry.c.payload["event_type"].astext == "network_flow",
            ).order_by(telemetry.c.received_at.desc()).limit(1)
        )
        events = [dict(row) for row in connection.execute(recent).mappings()]
    hours = [
        {"start": timestamp, "events": counts.get(timestamp, 0)}
        for timestamp in (first_hour + timedelta(hours=index) for index in range(24))
    ]
    return {
        "status": "available" if events else "empty",
        "hours": hours,
        "recent_events": events,
        "last_live_flow": last_live_flow,
        "last_received": events[0]["received_at"] if events else None,
        "event_count": sum(hour["events"] for hour in hours),
    }


def shadow_snapshot(directory: Path | None, scope: dict[str, UUID]) -> dict:
    if directory is None:
        return {"status": "unconfigured"}
    manifest_path = directory / "run.json"
    if not manifest_path.exists():
        return {"status": "waiting"}
    with manifest_path.open("rb") as stream:
        manifest = json.loads(stream.read(16 * 1024 + 1))
    if (
        not isinstance(manifest, dict) or manifest.get("version") != 1
        or any(manifest.get(key) != str(value) for key, value in scope.items())
    ):
        return {"status": "scope_mismatch"}

    recent_files = nlargest(
        12, (path for path in directory.iterdir() if WINDOW_NAME.fullmatch(path.name))
    )
    if not recent_files:
        return {"status": "waiting"}

    summaries = []
    for path in recent_files:
        if path.is_symlink():
            raise ValueError("unexpected shadow result path")
        with path.open("rb") as stream:
            size = stream.seek(0, 2)
            stream.seek(max(0, size - 16 * 1024))
            lines = stream.read(16 * 1024).rstrip().rsplit(b"\n", 1)
        summary = ShadowSummary.model_validate_json(lines[-1])
        if (
            summary.window_start.strftime("%Y%m%dT%H%M%SZ.jsonl") != path.name
            or summary.window_end - summary.window_start != timedelta(minutes=5)
            or any(item.would_flag > summary.windows for item in summary.detectors.values())
        ):
            raise ValueError("invalid shadow interval summary")
        summaries.append(summary.model_dump(mode="json", exclude={"status", "mode"}))
    return {"status": "available", "intervals": summaries}


def create_app() -> FastAPI:
    dashboard = DashboardSettings()
    settings = Settings()
    if settings.database_url is None:
        raise ValueError("set NEXGUARD_DATABASE_URL before starting the dashboard")
    engine = database_engine(postgres_url(settings.database_url.get_secret_value()))
    if dashboard.accounts_file is None:
        accounts = {"operator": LegacyOperatorSettings().account()}
    else:
        accounts = load_accounts(dashboard.accounts_file)
    demo = json.loads(dashboard.demo_file.read_text()) if dashboard.demo_file else None
    jobs = UploadJobs()
    basic_auth = HTTPBasic(auto_error=False)

    def authenticate(request: Request, credentials: Annotated[HTTPBasicCredentials | None, Depends(basic_auth)]) -> Account:
        if credentials is not None:
            account = accounts.get(credentials.username)
            supplied = sha256(credentials.password.encode()).hexdigest()
            if compare_digest(supplied, account.token_sha256 if account else "0" * 64) and account:
                for key, value in account.scope().items():
                    if any(item != str(value) for item in request.query_params.getlist(key)):
                        raise HTTPException(403, "Scope outside account assignment")
                return account
        raise HTTPException(401, "Operator credentials required",
                            headers={"WWW-Authenticate": 'Basic realm="NexGuard"'})

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            engine.dispose()

    app = FastAPI(
        title="NexGuard SOC", docs_url=None, redoc_url=None, openapi_url=None,
        dependencies=[Depends(authenticate)], lifespan=lifespan,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update({
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; "
                                       "base-uri 'none'; form-action 'none'",
            "X-Content-Type-Options": "nosniff",
        })
        return response

    @app.get("/architecture", include_in_schema=False)
    @app.get("/traffic", include_in_schema=False)
    @app.get("/alerts", include_in_schema=False)
    @app.get("/timeline", include_in_schema=False)
    @app.get("/integrity", include_in_schema=False)
    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(ASSETS / "index.html")

    @app.get("/dashboard.css", include_in_schema=False)
    def stylesheet() -> FileResponse:
        return FileResponse(ASSETS / "dashboard.css", media_type="text/css")

    @app.get("/dashboard.js", include_in_schema=False)
    def script() -> FileResponse:
        return FileResponse(ASSETS / "dashboard.js", media_type="text/javascript")

    @app.get("/api/overview")
    def overview(account: Annotated[Account, Depends(authenticate)]) -> dict:
        scope = account.scope()
        now = datetime.now(UTC)
        try:
            database = telemetry_snapshot(engine, scope, now)
        except SQLAlchemyError:
            database = {"status": "unavailable"}
        try:
            directory = dashboard.shadow_directory
            if dashboard.accounts_file and directory:
                directory = directory / str(account.organization_id) / str(account.site_id) / str(account.source_id)
            shadow = shadow_snapshot(directory, scope)
        except (OSError, ValueError):
            shadow = {"status": "unavailable"}
        try:
            with engine.connect() as conn:
                latest = alert_list(conn, scope, None, 6)
                total = conn.scalar(select(func.count()).select_from(alert_blocks).where(*scoped(alert_blocks, scope)))
                category = alert_blocks.c.record["title"].astext
                counts = dict(conn.execute(select(category, func.count())
                              .where(*scoped(alert_blocks, scope)).group_by(category)).all())
                minutes = traffic_minutes(conn, scope, now)
            alerts = {"status": "available", "count": total, "recent": latest, "categories": counts}
        except SQLAlchemyError:
            alerts, minutes = {"status": "unavailable"}, []
        return {
            "sensor_health": heartbeat_snapshot(dashboard.heartbeat_directory, scope, datetime.now(UTC)),
            "demo": demo if demo and demo["scope"] == {k: str(v) for k, v in scope.items()} else None,
            "scope": scope, "role": account.role, "as_of": now, "telemetry": database, "shadow": shadow,
            "alerts": alerts, "minutes": minutes,
        }

    @app.get("/api/alerts")
    def alerts_page(account: Annotated[Account, Depends(authenticate)], before: int | None = Query(None, ge=1)):
        with engine.connect() as conn:
            return alert_list(conn, account.scope(), before, 50)

    @app.get("/api/alerts/{height}")
    def alert_detail(height: int, account: Annotated[Account, Depends(authenticate)]):
        with engine.connect() as conn:
            result = block_detail(conn, account.scope(), height)
        if result is None:
            raise HTTPException(404, "Alert unavailable")
        return result

    @app.get("/api/timeline")
    def timeline(account: Annotated[Account, Depends(authenticate)], before: UtcTimestamp | None = None,
                 event_id: UUID | None = None, kind: Literal["network_flow", "endpoint_metrics", "authentication_failure", "detection"] | None = None):
        if (before is None) != (event_id is None):
            raise HTTPException(422, "Both cursor fields are required")
        source = account.scope()
        events = select(telemetry.c.payload, telemetry.c.received_at, telemetry.c.event_id.label("cursor_id")
                        ).where(*scoped(telemetry, source))
        if kind:
            events = events.where(telemetry.c.payload["event_type"].astext == kind)
        blocks = select(func.jsonb_build_object(
            "event_type", literal("detection"), "height", alert_blocks.c.height,
            "origin", alert_blocks.c.record["origin"], "title", alert_blocks.c.record["title"],
        ).label("payload"), cast(alert_blocks.c.record["detected_at"].astext,
                                telemetry.c.received_at.type).label("received_at"),
            cast(func.substr(alert_blocks.c.alert_key, 1, 32), Uuid).label("cursor_id")
        ).where(*scoped(alert_blocks, source))
        stream = (blocks if kind == "detection" else events if kind else union_all(events, blocks)).subquery()
        query = select(stream)
        if before is not None:
            query = query.where(tuple_(stream.c.received_at, stream.c.cursor_id) < tuple_(before, event_id))
        with engine.connect() as conn:
            return [dict(r) for r in conn.execute(query.order_by(stream.c.received_at.desc(),
                    stream.c.cursor_id.desc()).limit(50)).mappings()]

    @app.get("/api/events/{event_id}")
    def event_detail(event_id: UUID, account: Annotated[Account, Depends(authenticate)]):
        with engine.connect() as conn:
            row = conn.execute(select(telemetry.c.payload, telemetry.c.received_at).where(
                *scoped(telemetry, account.scope()), telemetry.c.event_id == event_id)).mappings().first()
        if row is None:
            raise HTTPException(404, "Event unavailable")
        return dict(row)

    @app.get("/api/integrity")
    def integrity(account: Annotated[Account, Depends(authenticate)]):
        scope = account.scope()
        anchor = None
        try:
            if dashboard.evidence_directory:
                path = (dashboard.evidence_directory / str(account.organization_id) / str(account.site_id)
                        / f"{account.source_id}.checkpoint.json")
                if path.exists():
                    if not dashboard.evidence_public_key:
                        raise ValueError("Checkpoint has no configured trust key")
                    anchor = read_anchor(path, dashboard.evidence_public_key)
            with engine.connect() as conn:
                head = verify_chain(conn, scope, anchor)
            return {"valid": True, "height": head["height"], "head": head["head"],
                    "signed_height": anchor["height"] if anchor else None}
        except (KeyError, TypeError, OSError, ValueError):
            return {"valid": False, "detail": "Ledger or checkpoint verification failed"}

    @app.get("/api/evidence")
    def evidence(account: Annotated[Account, Depends(authenticate)]) -> Response:
        account.require("exporter")
        if not dashboard.evidence_directory or not dashboard.evidence_public_key:
            raise HTTPException(503, "Evidence publishing is unconfigured")
        path = (dashboard.evidence_directory / str(account.organization_id)
                / str(account.site_id) / f"{account.source_id}.zip")
        try:
            data = read_limited(path, 16 << 20)
        except FileNotFoundError:
            raise HTTPException(404, "Evidence unavailable") from None
        except (OSError, ValueError):
            raise HTTPException(503, "Evidence unavailable") from None
        try:
            verify_bundle(BytesIO(data), dashboard.evidence_public_key)
            with ZipFile(BytesIO(data)) as archive:
                report = CampaignReport.model_validate_json(archive.read("campaigns.json"))
            if any(getattr(report, key) != value for key, value in account.scope().items()):
                raise ValueError("unexpected scope")
        except (InvalidSignature, UnsupportedAlgorithm, OSError, ValueError, BadZipFile, KeyError):
            raise HTTPException(503, "Evidence unavailable") from None
        return Response(data, media_type="application/zip", headers={
            "Content-Disposition": 'attachment; filename="evidence.zip"'})

    @app.post("/api/upload-jobs", status_code=201)
    async def upload(request: Request, account: Annotated[Account, Depends(authenticate)]):
        return await jobs.submit(request, account)

    @app.get("/api/upload-jobs/{job_id}")
    async def upload_result(job_id: UUID, account: Annotated[Account, Depends(authenticate)]):
        return jobs.get(account, job_id)

    return app
