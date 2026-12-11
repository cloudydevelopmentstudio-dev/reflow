"""Application factory.

Wires the routers, the security middleware (body size limit, security headers, request IDs,
metrics) and the background loop that relays outbox events and expires unpaid orders.
"""
import asyncio
import contextlib
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, select, text
from sqlalchemy.orm.exc import StaleDataError

from app.config import get_settings
from app.db import SessionLocal, create_schema, engine
from app.models import OutboxEvent
from app.routers import admin, auth, orders, products, webhooks
from app.services.metrics import Metrics
from app.services.outbox import relay_once
from app.services.sweeper import expire_unpaid
from app.services.throttle import TokenBucket

LOG_FORMAT = '{"t":"%(asctime)s","lvl":"%(levelname)s","log":"%(name)s","msg":"%(message)s"}'
logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
log = logging.getLogger("reflow")


async def _outbox_loop(stop: asyncio.Event) -> None:
    """Background worker: relays outbox events and expires unpaid orders roughly once per second.
    In a larger deployment this runs as its own process; the functions it calls don't change."""
    while not stop.is_set():
        try:
            await relay_once(SessionLocal)
            await expire_unpaid(SessionLocal)
        except Exception:
            log.exception("outbox relay failed")
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=1.0)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await create_schema()
    stop = asyncio.Event()
    task = asyncio.create_task(_outbox_loop(stop)) if app.state.run_worker else None
    yield
    stop.set()
    if task:
        await task
    await engine.dispose()


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Cache-Control": "no-store",
}
DOCS_CSP = "default-src 'none'; script-src 'self' 'unsafe-inline' cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' cdn.jsdelivr.net; img-src 'self' data: fastapi.tiangolo.com; connect-src 'self'"  # noqa: E501


def create_app(run_worker: bool = True) -> FastAPI:
    s = get_settings()
    prod = s.env != "dev"
    app = FastAPI(title="reflow", version="0.2.0", lifespan=lifespan,
                  docs_url=None if prod else "/docs", redoc_url=None, openapi_url=None if prod else "/openapi.json",
                  description="Order and payment backend with idempotent writes and signed webhooks.")
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=s.allowed_hosts)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        # Never echo the client's input back: it can be unserializable (Infinity crashed the default
        # handler, found by fuzzing) and reflecting input is how injection payloads get rendered elsewhere.
        errors = [{"loc": list(e.get("loc", ())), "msg": e.get("msg", ""), "type": e.get("type", "")}
                  for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

    @app.exception_handler(StaleDataError)
    async def concurrent_update(request: Request, exc: StaleDataError):
        # Optimistic lock lost a race: the client should retry, nothing was half-written.
        return JSONResponse({"detail": "concurrent update, retry"}, status_code=409)
    app.state.run_worker = run_worker
    app.state.auth_limiter = TokenBucket(get_settings().auth_rate_per_min)
    app.state.metrics = Metrics()

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        rid = request.headers.get("X-Request-ID", "")[:64] or str(uuid.uuid4())
        start = time.perf_counter()
        length = request.headers.get("content-length")
        too_big = bool(length) and (not length.isdigit() or int(length) > s.max_body_bytes)
        chunked = "chunked" in request.headers.get("transfer-encoding", "")  # no length to check: refuse
        if too_big or (chunked and request.method in ("POST", "PUT", "PATCH")):
            return JSONResponse({"detail": "request body too large"}, status_code=413)
        response = await call_next(request)
        elapsed = time.perf_counter() - start
        route = request.scope.get("route")
        app.state.metrics.observe(request.method, getattr(route, "path", "unmatched"), response.status_code, elapsed)
        response.headers["X-Request-ID"] = rid
        response.headers.update(SECURITY_HEADERS)
        api_csp = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Content-Security-Policy"] = DOCS_CSP if request.url.path == "/docs" else api_csp
        log.info("%s %s %s %.1fms rid=%s", request.method, request.url.path, response.status_code,
                 elapsed * 1000, rid)
        return response

    @app.get("/healthz", tags=["ops"])
    async def healthz():
        return {"status": "ok"}

    @app.get("/readyz", tags=["ops"])
    async def readyz():
        async with engine.connect() as conn:
            await conn.execute(text("select 1"))
        return {"status": "ready"}

    @app.get("/metrics", tags=["ops"], response_class=PlainTextResponse)
    async def metrics():
        async with SessionLocal() as s:
            pending = await s.scalar(select(func.count()).select_from(OutboxEvent)
                                     .where(OutboxEvent.processed_at.is_(None), OutboxEvent.dead.is_(False)))
            dead = await s.scalar(select(func.count()).select_from(OutboxEvent).where(OutboxEvent.dead.is_(True)))
        return app.state.metrics.render({"outbox_pending": pending or 0, "outbox_dead_letters": dead or 0})

    for r in (auth.router, products.router, orders.router, webhooks.router, admin.router):
        app.include_router(r)
    return app


app = create_app()
