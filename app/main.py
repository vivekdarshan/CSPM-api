"""The API application.

uvicorn app.main:app --reload
"""

import logging

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.routing import APIRoute
from sqlalchemy import text

from app.config import get_settings
from app.core.db import api_engine
from app.core.errors import ApiError, install_error_handlers
from app.core.schemas import Problem
from app.modules import auth, cloud_accounts, organization, security


def _operation_id(route: APIRoute) -> str:
    return route.name  # short, stable names in the generated TypeScript


def create_app() -> FastAPI:
    # Their debug logs include credentials
    for name in ("boto3", "botocore", "urllib3"):
        logging.getLogger(name).setLevel(logging.WARNING)

    settings = get_settings()
    docs = not settings.is_production
    app = FastAPI(
        title="CSPM API",
        version="1.0.0",
        generate_unique_id_function=_operation_id,
        openapi_url="/api/v1/openapi.json" if docs else None,
        docs_url="/docs" if docs else None,
        redoc_url=None,
        responses={
            status: {"model": Problem, "description": description}
            for status, description in {
                401: "Not signed in",
                403: "Not allowed for your role",
                404: "Not found",
                409: "Conflict",
                422: "Invalid request",
            }.items()
        },
    )
    install_error_handlers(app)

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        # Responses hold tokens and security data, so nothing should cache them
        response.headers.setdefault("Cache-Control", "no-store")
        if settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
        max_age=600,
    )

    v1 = APIRouter(prefix="/api/v1")
    for module in (auth, organization, cloud_accounts, security):
        v1.include_router(module.router)
    app.include_router(v1)

    @app.get("/health", include_in_schema=False)
    def health() -> dict[str, str]:
        try:
            with api_engine().connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception as e:
            raise ApiError(503, "database_unavailable", "The database is unavailable.") from e
        return {"status": "ok"}

    return app


app = create_app()
