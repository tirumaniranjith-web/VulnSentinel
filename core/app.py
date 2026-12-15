"""FastAPI application factory for VulnSentinel."""

from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from core.api.v1.router import api_v1_router
from core.config import get_settings
from core.exceptions import VulnSentinelError
from core.logging import configure_logging, correlation_id_var, get_logger

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize logging, storage directories, and database schema on startup."""
    settings = get_settings()
    configure_logging(level=settings.log_level, log_format=settings.log_format)
    settings.ensure_directories()
    if settings.app_env != "test":
        try:
            from database.init_db import init_database

            init_database()
        except Exception as exc:
            logger.warning("Database auto-init skipped/failed on startup", extra={"error": str(exc)})
    logger.info(
        "VulnSentinel API starting",
        extra={"env": settings.app_env, "version": settings.app_version, "no_auth": settings.local_no_auth_mode},
    )
    yield
    logger.info("VulnSentinel API shutting down")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()

    application = FastAPI(
        title="VulnSentinel API",
        description="Intelligent Vulnerability Assessment & Security Automation Platform",
        version=settings.app_version,
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @application.middleware("http")
    async def attach_correlation_id(request: Request, call_next):
        cid = request.headers.get("X-Correlation-ID") or str(uuid4())
        token = correlation_id_var.set(cid)
        try:
            response = await call_next(request)
            response.headers["X-Correlation-ID"] = cid
            return response
        finally:
            correlation_id_var.reset(token)

    @application.exception_handler(VulnSentinelError)
    async def handle_domain_error(_request: Request, exc: VulnSentinelError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": exc.error_code,
                "message": exc.message,
                "details": exc.details,
            },
        )

    @application.get("/health", tags=["system"])
    def liveness() -> dict[str, str]:
        return {"status": "ok", "service": settings.app_name, "version": settings.app_version}

    application.include_router(api_v1_router)

    # Serve compiled React frontend when running standalone via `python run.py`
    frontend_dist = Path(__file__).resolve().parent.parent / "frontend" / "dist"
    if frontend_dist.is_dir() and (frontend_dist / "index.html").is_file():
        assets_dir = frontend_dist / "assets"
        if assets_dir.is_dir():
            application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @application.get("/{full_path:path}", include_in_schema=False)
        def serve_spa(full_path: str):
            if full_path.startswith("api/") or full_path in {"docs", "redoc", "openapi.json", "health"}:
                return JSONResponse(status_code=404, content={"detail": "Not found"})
            candidate = (frontend_dist / full_path).resolve()
            if full_path and candidate.is_file() and candidate.is_relative_to(frontend_dist):
                return FileResponse(candidate)
            return FileResponse(frontend_dist / "index.html")

    return application


app = create_app()
