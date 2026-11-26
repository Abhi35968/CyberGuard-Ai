import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError, SQLAlchemyError, TimeoutError as PoolTimeout

from app.api.comparison import router as comparison_router
from app.api.health import router as health_router
from app.api.inventory import router as inventory_router
from app.api.investigations import router as investigations_router
from app.api.ml import router as ml_router
from app.api.monitoring import router as monitoring_router
from app.api.risk import router as risk_router
from app.api.vulnerabilities import router as vulnerabilities_router
from app.core.config import get_settings
from app.core.local_http import LocalHttpBoundary

app = FastAPI(title=get_settings().app_name)
app.add_middleware(LocalHttpBoundary)
app.include_router(health_router)
app.include_router(inventory_router)
app.include_router(vulnerabilities_router)
app.include_router(risk_router)
app.include_router(ml_router)
app.include_router(investigations_router)
app.include_router(monitoring_router)
app.include_router(comparison_router)
logger = logging.getLogger(__name__)


@app.exception_handler(OperationalError)
@app.exception_handler(PoolTimeout)
async def database_unavailable(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    logger.warning("database_operation_failed method=%s error=%s", request.method, type(exc).__name__)
    return JSONResponse({"detail": "Database unavailable. Try again later."}, status_code=503)


@app.exception_handler(SQLAlchemyError)
async def database_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    logger.error("database_request_failed method=%s error=%s", request.method, type(exc).__name__)
    return JSONResponse({"detail": "The database operation could not be completed."}, status_code=500)


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
    errors = [{field: error[field] for field in ("loc", "msg", "type")} for error in exc.errors()]
    return JSONResponse({"detail": errors}, status_code=422)
