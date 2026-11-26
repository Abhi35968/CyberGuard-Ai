import logging

from fastapi import APIRouter, Response, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.db.session import create_session
from app.schemas.health import DatabaseHealth, Health

router = APIRouter(tags=["health"])
logger = logging.getLogger(__name__)


@router.get("/health")
def health() -> Health:
    return Health()


@router.get(
    "/health/db",
    responses={503: {"model": DatabaseHealth, "description": "Database unavailable"}},
)
def database_health(response: Response) -> DatabaseHealth:
    try:
        with create_session() as session:
            session.execute(text("SELECT 1")).scalar_one()
    except SQLAlchemyError as exc:
        logger.warning("Database health check failed (%s)", type(exc).__name__)
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return DatabaseHealth(status="unavailable")
    return DatabaseHealth(status="ok")
