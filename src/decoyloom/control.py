import asyncio
import contextlib
from collections import deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Response
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress

from .agents import Orchestrator
from .analysis import Analyzer
from .architect import Architect
from .config import Settings
from .delivery import DeliveryReport
from .management import build_management
from .metrics import render_metrics
from .recovery import keep_running
from .security import Guard
from .stix import enrich_session, export_session_bundle, export_window_bundle
from .store import Store
from .views import project


class IngestEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sensor_id: str = Field(min_length=1, max_length=80)
    source_ip: IPvAnyAddress
    event_uid: str = Field(min_length=16, max_length=80, pattern=r"^[a-zA-Z0-9_-]+$")
    request_id: str = Field(min_length=1, max_length=80)
    kind: str = Field(min_length=1, max_length=80)
    data: dict = Field(default_factory=dict)
    observed_at: str | None = Field(default=None, max_length=64)
    sequence: int | None = Field(default=None, ge=0)
    source_port: int | None = Field(default=None, ge=0, le=65535)


def _event_id(value):
    text = str(value)
    if not text.isdigit():
        raise HTTPException(400, "Invalid event id")
    event_id = int(text)
    if event_id < 1:
        raise HTTPException(400, "Invalid event id")
    return event_id


def _session_id(value):
    session_id = str(value or "")
    if not session_id or len(session_id) > 64:
        raise HTTPException(400, "Invalid session id")
    return session_id


def create_control(settings: Settings | None = None, evaluator=None):
    settings = settings or Settings.from_env()
    settings.require("ingest_token", "read_token", "admin_token")
    if settings.metrics_token:
        settings.require("ingest_token", "read_token", "admin_token", "metrics_token")
        if settings.metrics_token in (
            settings.ingress_token,
            settings.jev_key,
            settings.pseudonym_salt,
        ):
            raise ValueError("Use a dedicated metrics credential")
    from .personas import activate_from_settings

    activate_from_settings(settings)
    store = Store(settings)
    analyzer = Analyzer(settings, store, evaluator)
    investigator = Orchestrator(store)
    architect = Architect(store)
    retries = deque(maxlen=32)

    async def read(path, params):
        if path == "/v1/deception-plans":
            try:
                return architect.reports(**params)
            except ValueError as exc:
                raise HTTPException(422, "Invalid review count") from exc
        if path == "/v1/agent-reports":
            try:
                return investigator.reports(**params)
            except ValueError as exc:
                raise HTTPException(422, "Invalid report page") from exc
        if path == "/v1/intelligence":
            result = store.intelligence(**params)
            with store.lock:
                pending, overdue = store.db.execute(
                    "SELECT count(*), count(*) FILTER (WHERE julianday(queued) < "
                    "julianday('now','-5 minutes')) FROM agent_jobs WHERE report IS NULL"
                ).fetchone()
            result["operations"] = {
                "control_worker_retries": list(retries),
                "investigator_enabled": settings.agent_provider != "off",
                "pending_investigations": pending,
                "overdue_investigations": overdue,
            }
            return result
        if path == "/v1/intel/stix":
            try:
                return export_window_bundle(store, **params)
            except ValueError as exc:
                raise HTTPException(422, "Invalid query") from exc
        if path == "/v1/stats":
            return store.stats()
        if path.startswith("/v1/events/"):
            item = store.get_event(_event_id(path.rsplit("/", 1)[1]))
            if not item:
                raise HTTPException(404, "Event not found")
            return {"event": item, "content_trust": "untrusted_network_observations"}
        if path.startswith("/v1/sessions/") and path.endswith("/chains"):
            session_id = _session_id(path[len("/v1/sessions/") : -len("/chains")])
            item = store.get_session_chains(session_id)
            if not item:
                raise HTTPException(404, "Session not found")
            return item
        if path.startswith("/v1/sessions/") and path.endswith("/stix"):
            session_id = _session_id(path[len("/v1/sessions/") : -len("/stix")])
            try:
                bundle = export_session_bundle(store, session_id, tlp=params.get("tlp", "amber"))
            except ValueError as exc:
                raise HTTPException(422, "Invalid query") from exc
            if not bundle:
                raise HTTPException(404, "Session not found")
            return bundle
        if path == "/v1/sensor-health":
            return project(store, "sensor-health")
        parts = path.split("/")
        if (
            len(parts) == 5
            and parts[:3] == ["", "v1", "sessions"]
            and parts[4]
            in (
                "campaign-graph",
                "attack-timeline",
                "device-history",
                "investigation-report",
                "threat-intelligence",
                "compare",
            )
        ):
            return project(store, parts[4], _session_id(parts[3]), **params)
        if path.startswith("/v1/sessions/"):
            session_id = _session_id(path.rsplit("/", 1)[1])
            item = store.get_session(session_id)
            if not item:
                raise HTTPException(404, "Session not found")
            item["jev_review"] = store.latest_analysis(session_id) or {
                "status": (
                    "disabled"
                    if not settings.jev_enabled
                    else "missing_key"
                    if not settings.jev_key
                    else "not_reviewed"
                )
            }
            alerts = store.page("alerts", session_id=session_id, limit=500)["items"]
            item = enrich_session(item, alerts)
            return {"session": item, "content_trust": "untrusted_network_observations"}
        if path == "/v1/sessions":
            try:
                return store.page_sessions(**params)
            except ValueError as exc:
                raise HTTPException(422, "Invalid query") from exc
        table = {"/v1/events": "events", "/v1/alerts": "alerts", "/v1/analyses": "analyses"}[path]
        try:
            return store.page(table, **params)
        except ValueError as exc:
            raise HTTPException(422, "Invalid query") from exc

    mcp = build_management(read)
    mcp_app = mcp.streamable_http_app(
        json_response=True,
        stateless_http=True,
        max_request_body_size=settings.max_body,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[v + ":*" for v in settings.hosts] + settings.hosts,
            allowed_origins=settings.origins,
        ),
    )

    async def worker():
        while True:
            await asyncio.sleep(settings.jev_interval)
            await analyzer.run()

    @asynccontextmanager
    async def lifespan(app):
        async with mcp_app.router.lifespan_context(mcp_app):
            tasks = []
            if settings.jev_enabled:
                tasks.append(asyncio.create_task(keep_running("jev", worker, retries=retries)))
            if settings.agent_provider != "off":
                tasks.append(
                    asyncio.create_task(
                        keep_running("investigator", investigator.serve, retries=retries)
                    )
                )
            if settings.architect_mode != "off":
                tasks.append(
                    asyncio.create_task(keep_running("architect", architect.serve, retries=retries))
                )
            try:
                yield
            finally:
                for task in tasks:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                store.close()

    app = FastAPI(
        title="Decoyloom Control API",
        version="0.2.0",
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url=None,
    )
    app.state.investigator = investigator
    app.state.store, app.state.mcp, app.state.analyzer = store, mcp, analyzer

    @app.get("/healthz", include_in_schema=False)
    async def health():
        return {"status": "ok"}

    if settings.metrics_token:

        @app.get("/metrics", include_in_schema=False)
        def metrics():
            return Response(
                render_metrics(store, retries),
                headers={
                    "Content-Type": "text/plain; version=0.0.4; charset=utf-8",
                    "Cache-Control": "no-store",
                },
            )

    @app.post("/ingest", include_in_schema=False)
    async def ingest(event: IngestEvent | DeliveryReport):
        if isinstance(event, DeliveryReport):
            store.update_delivery(event)
            return {"accepted": True}
        value = event.model_dump(mode="json")
        return {"event_id": store.add_event(value)}

    @app.get("/v1/events")
    async def events(
        after_id: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=500),
        source_ip: str | None = None,
        kind: str | None = None,
        session_id: str | None = None,
    ):
        return await read(
            "/v1/events",
            {
                "after_id": after_id,
                "limit": limit,
                "source_ip": source_ip,
                "kind": kind,
                "session_id": session_id,
            },
        )

    @app.get("/v1/events/{event_id}")
    async def event(event_id: str):
        return await read(f"/v1/events/{_event_id(event_id)}", {})

    @app.get("/v1/alerts")
    async def alerts(
        after_id: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=500),
        source_ip: str | None = None,
        session_id: str | None = None,
    ):
        return await read(
            "/v1/alerts",
            {
                "after_id": after_id,
                "limit": limit,
                "source_ip": source_ip,
                "session_id": session_id,
            },
        )

    @app.get("/v1/analyses")
    async def analyses(
        after_id: int = Query(0, ge=0),
        limit: int = Query(100, ge=1, le=500),
        session_id: str | None = None,
    ):
        return await read(
            "/v1/analyses",
            {"after_id": after_id, "limit": limit, "session_id": session_id},
        )

    @app.get("/v1/sessions")
    async def sessions(
        after_id: str = "",
        limit: int = Query(100, ge=1, le=500),
        source_ip: str | None = None,
        fingerprint: str | None = None,
    ):
        return await read(
            "/v1/sessions",
            {
                "after_id": after_id,
                "limit": limit,
                "source_ip": source_ip,
                "fingerprint": fingerprint,
            },
        )

    @app.get("/v1/sessions/{session_id}/campaign-graph")
    async def get_campaign_graph(session_id: str):
        return await read(f"/v1/sessions/{session_id}/campaign-graph", {})

    @app.get("/v1/sessions/{session_id}/attack-timeline")
    async def get_attack_timeline(session_id: str, after_event_id: int = 0, limit: int = 50):
        return await read(
            f"/v1/sessions/{session_id}/attack-timeline",
            {"after_event_id": after_event_id, "limit": limit},
        )

    @app.get("/v1/sessions/{session_id}/device-history")
    async def get_device_history(session_id: str):
        return await read(f"/v1/sessions/{session_id}/device-history", {})

    @app.get("/v1/sessions/{session_id}/investigation-report")
    async def get_investigation_report(session_id: str):
        return await read(f"/v1/sessions/{session_id}/investigation-report", {})

    @app.get("/v1/sessions/{session_id}/threat-intelligence")
    async def get_threat_intelligence(session_id: str):
        return await read(f"/v1/sessions/{session_id}/threat-intelligence", {})

    @app.get("/v1/sessions/{session_id}/compare")
    async def compare_sessions(session_id: str, other_session_id: str):
        return await read(
            f"/v1/sessions/{session_id}/compare",
            {"other_session_id": _session_id(other_session_id)},
        )

    @app.get("/v1/deception-plans")
    async def deception_plans(limit: int = Query(5, ge=1, le=24)):
        return await read("/v1/deception-plans", {"limit": limit})

    @app.get("/v1/agent-reports")
    async def agent_reports(
        after_event_id: int = Query(0, ge=0, lt=2**63), limit: int = Query(20, ge=1, le=50)
    ):
        return await read("/v1/agent-reports", {"after_event_id": after_event_id, "limit": limit})

    @app.get("/v1/sensor-health")
    async def get_sensor_health():
        return await read("/v1/sensor-health", {})

    @app.get("/v1/sessions/{session_id}/chains")
    async def session_chains(session_id: str):
        return await read(f"/v1/sessions/{session_id}/chains", {})

    @app.get("/v1/sessions/{session_id}/stix")
    async def session_stix(
        session_id: str,
        tlp: str = Query("amber", pattern=r"^(white|green|amber|red)$"),
    ):
        return await read(f"/v1/sessions/{session_id}/stix", {"tlp": tlp})

    @app.get("/v1/sessions/{session_id}")
    async def session(session_id: str):
        return await read(f"/v1/sessions/{session_id}", {})

    @app.get("/v1/intelligence")
    async def intelligence(minutes: int = Query(60, ge=1, le=1440)):
        return await read("/v1/intelligence", {"minutes": minutes})

    @app.get("/v1/intel/stix")
    async def intel_stix(
        minutes: int = Query(60, ge=1, le=1440),
        limit: int = Query(100, ge=1, le=500),
        min_severity: str | None = Query(None, pattern=r"^(low|medium|high|critical)$"),
        tlp: str = Query("amber", pattern=r"^(white|green|amber|red)$"),
    ):
        return await read(
            "/v1/intel/stix",
            {
                "minutes": minutes,
                "limit": limit,
                "min_severity": min_severity,
                "tlp": tlp,
            },
        )

    @app.get("/v1/stats")
    async def stats():
        return await read("/v1/stats", {})

    @app.post("/v1/analysis/run")
    async def analyze():
        return await analyzer.run()

    app.mount("/", mcp_app)
    app.add_middleware(Guard, settings=settings, control=True)
    return app
