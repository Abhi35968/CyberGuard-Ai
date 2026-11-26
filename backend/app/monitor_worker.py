import argparse
from datetime import UTC, datetime
import logging
import signal
from threading import Event
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from app.db.session import get_session_factory
from app.services.monitoring import MonitoringConflict, enqueue, locked_application, run_once


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the CyberGuard PostgreSQL monitoring worker.")
    parser.add_argument("--once", action="store_true", help="Process one due or queued run and exit.")
    parser.add_argument("--application-id", type=UUID, help="Queue and process one opted-in application with --once.")
    args = parser.parse_args()
    if args.application_id and not args.once:
        parser.error("--application-id requires --once")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    logger = logging.getLogger("cyberguard.monitoring")
    factory = get_session_factory()
    stop = Event()

    def shutdown(*_args) -> None:
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, shutdown)
    if args.application_id:
        try:
            with factory() as db, db.begin():
                if locked_application(db, args.application_id) is None:
                    raise MonitoringConflict("Application not found.")
                enqueue(db, args.application_id, datetime.now(UTC))
        except MonitoringConflict as exc:
            logger.error("%s", exc)
            return 2
        except SQLAlchemyError as exc:
            logger.error("monitoring_queue_unavailable error=%s", type(exc).__name__)
            return 1
    logger.info("monitoring_worker_started once=%s", args.once)
    while not stop.is_set():
        try:
            job = run_once(factory, args.application_id)
        except SQLAlchemyError as exc:
            logger.error("monitoring_queue_unavailable error=%s", type(exc).__name__)
            if args.once:
                return 1
            stop.wait(15)
            continue
        if args.once:
            if job is None:
                logger.info("No monitoring work is ready for this worker.")
            break
        if job is None:
            stop.wait(5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
