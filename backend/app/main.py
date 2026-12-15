"""FastAPI application factory."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import TimeoutError as PoolTimeout
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import __version__
from app.config import get_settings
from app.routers import ai, auth, documents, exports, findings, health, recognizers, workspaces
from app.services import jobs
from app.services.log_redaction import redact_text
from app.services.retention import sweeper

log = logging.getLogger("privacylens")

SPA_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    "font-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; "
    "form-action 'self'"
)


class RedactingFilter(logging.Filter):
    """Last line of defence: scrub tokens, API keys, credentials and passwords from every log record.

    The application never logs document content, file names or finding values in the first place; this filter
    catches credentials that might appear in third-party library messages.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = redact_text(message)
        if cleaned != message:
            record.msg, record.args = cleaned, None
        return True


def _run_migrations() -> None:
    from alembic import command
    from alembic.config import Config

    backend_dir = Path(__file__).resolve().parent.parent
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    command.upgrade(cfg, "head")


def body_limit(path: str) -> int:
    """Largest accepted request body for a path."""
    s = get_settings()
    if path.endswith("/documents"):
        return s.max_upload_bytes + 64 * 1024
    if path.endswith("/recognizers/test"):
        return 64 * 1024
    return 128 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    if settings.run_migrations_on_start:
        _run_migrations()
    if settings.app_env != "test":
        from app.detection.engine import warm_up

        warm_up()
        resumed = jobs.resume_interrupted()
        if resumed:
            log.info("re-queued %d interrupted job(s)", resumed)
        sweeper.start()
    log.info("%s %s started (env=%s)", settings.app_name, __version__, settings.app_env)
    yield
    sweeper.stop()
    jobs.shutdown_pool()


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(
        level=settings.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    for handler in logging.getLogger().handlers:
        if not any(isinstance(f, RedactingFilter) for f in handler.filters):
            handler.addFilter(RedactingFilter())
    # httpx logs full request URLs at INFO; provider URLs never carry secrets, but keep logs quiet anyway.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    from app.detection.engine import quiet_third_party_loggers

    quiet_third_party_loggers()
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        lifespan=lifespan,
        docs_url=None if settings.is_production else "/api/docs",
        redoc_url=None,
        openapi_url=None if settings.is_production else "/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-PL-Client", "X-Filename"],
        expose_headers=["Content-Disposition", "X-Page-Width", "X-Page-Height"],
        max_age=600,
    )

    @app.middleware("http")
    async def guard(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request_id = uuid.uuid4().hex[:12]
        length = request.headers.get("content-length")
        if length and (not length.isdigit() or int(length) > body_limit(request.url.path)):
            return JSONResponse({"detail": "Request body too large."}, status_code=413)
        if (
            request.method in ("POST", "PUT", "PATCH")
            and not length
            and request.headers.get("transfer-encoding")
        ):
            return JSONResponse({"detail": "Content-Length is required."}, status_code=411)
        try:
            response = await call_next(request)
        except Exception:
            log.exception("unhandled error (request %s)", request_id)
            response = JSONResponse(
                {"detail": "Internal server error", "request_id": request_id}, status_code=500
            )
        response.headers["X-Request-ID"] = request_id
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", SPA_CSP)
        if settings.is_production:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {"loc": [str(p) for p in e.get("loc", [])], "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        first = errors[0] if errors else {"msg": "Invalid request"}
        field = ".".join(x for x in first.get("loc", [])[1:] if x) if errors else ""
        message = f"{field}: {first['msg']}" if field else first["msg"]
        return JSONResponse({"detail": message, "errors": errors[:20]}, status_code=422)

    @app.exception_handler(PoolTimeout)
    async def pool_timeout(request: Request, exc: PoolTimeout) -> JSONResponse:
        log.error("no database connection became free in time")
        return JSONResponse(
            {"detail": "The server is busy. Try again in a moment."},
            status_code=503,
            headers={"Retry-After": "10"},
        )

    for module in (auth, workspaces, documents, findings, exports, recognizers, ai, health):
        app.include_router(module.router)

    dist = Path(settings.frontend_dist).resolve() if settings.frontend_dist else None
    if dist and (dist / "index.html").exists():
        if (dist / "assets").exists():
            app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")
        index = dist / "index.html"

        @app.exception_handler(StarletteHTTPException)
        async def spa_fallback(request: Request, exc: StarletteHTTPException) -> Response:
            path = request.url.path
            if exc.status_code == 404 and request.method in ("GET", "HEAD") and not path.startswith("/api"):
                candidate = (dist / path.lstrip("/")).resolve()
                if candidate.is_file() and candidate.is_relative_to(dist):
                    return FileResponse(candidate)
                return FileResponse(index, headers={"Cache-Control": "no-cache"})
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
    else:

        @app.get("/", include_in_schema=False)
        def root() -> dict[str, str]:
            return {"name": settings.app_name, "api": "/api", "docs": "/api/docs"}

    @app.get("/api", include_in_schema=False)
    def api_root() -> dict[str, str]:
        return {"name": settings.app_name, "version": __version__}

    return app


def get_app() -> FastAPI:
    return create_app()
