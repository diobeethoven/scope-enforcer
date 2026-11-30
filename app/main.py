"""
Main application Scope Enforcer.

- Memvalidasi konfigurasi dan kebijakan saat start (fail-closed).
- Mendaftarkan router. Tanpa CORS.
- Exception handler global dengan format ErrorResponse yang konsisten dan
  teks generik (tidak membocorkan detail).
- Dokumentasi interaktif hanya aktif saat APP_ENV=development.
"""

from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.routes import router
from app.core.config import get_settings
from app.core.policy import get_policy
from app.schemas.response_schema import ErrorResponse

APP_VERSION = "1.0.0"
NO_STORE = {"Cache-Control": "no-store"}

_HTTP_ERRORS = {
    404: ("not_found", "Resource tidak ditemukan."),
    405: ("method_not_allowed", "Metode tidak diizinkan."),
}


def _error(status: int, error: str, detail: str, headers: dict[str, str] | None = None) -> JSONResponse:
    body = ErrorResponse(error=error, detail=detail).model_dump(mode="json")
    return JSONResponse(status_code=status, content=body, headers={**NO_STORE, **(headers or {})})


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Gagal di sini -> server tidak start (fail-closed).
    settings = get_settings()
    if getattr(settings, "policy_store_enabled", False):
        # Never crash on a bad profile: requests are denied (policy_unavailable) instead.
        from app.core.policy_runtime import get_runtime
        get_runtime().current()
    else:
        get_policy()
    yield


def create_app(settings: Any = None) -> FastAPI:
    settings = settings or get_settings()
    development = settings.app_env == "development"

    app = FastAPI(
        title=settings.app_name,
        version=APP_VERSION,
        description="Independent Scope Enforcer for LLM-based web penetration testing.",
        lifespan=lifespan,
        docs_url="/docs" if development else None,
        redoc_url=None,
        openapi_url="/openapi.json" if development else None,
    )
    app.include_router(router)
    if getattr(settings, "policy_store_enabled", False):
        from app.api.admin import router as admin_router
        app.include_router(admin_router)

    if getattr(settings, "approval_enabled", False):
        from app.api.approval import router as approval_router
        app.include_router(approval_router)

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException):
        error, detail = _HTTP_ERRORS.get(exc.status_code, ("http_error", "Permintaan tidak dapat diproses."))
        headers = dict(exc.headers) if exc.headers else None
        return _error(exc.status_code, error, detail, headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        return _error(422, "invalid_request", "Request tidak valid.")

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception):
        return _error(500, "internal_error", "Terjadi kesalahan internal.")

    return app


app = create_app()
