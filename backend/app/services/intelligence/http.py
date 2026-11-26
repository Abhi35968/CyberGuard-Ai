import json
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from math import isfinite
from threading import BoundedSemaphore, Lock
from time import monotonic, sleep
from typing import Any

import httpx

MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_CACHE_BYTES = 32 * 1024 * 1024
TRANSIENT = {408, 425, 429, 500, 502, 503, 504}
OUTBOUND = BoundedSemaphore(2)
NVD_LOCK = Lock()
_nvd_next_request = 0.0


class SourceError(Exception):
    pass


@dataclass(frozen=True)
class Snapshot:
    payload: Any
    retrieved_at: datetime
    expires_at: datetime

    @classmethod
    def new(cls, payload: Any, ttl: timedelta, retrieved_at: datetime | None = None) -> "Snapshot":
        now = retrieved_at or datetime.now(UTC)
        return cls(payload, now, now + ttl)


class ResponseCache:
    def __init__(self) -> None:
        self._data: OrderedDict[tuple, tuple[Snapshot, int]] = OrderedDict()
        self._lock = Lock()
        self._size = 0

    def get(self, key: tuple) -> Snapshot | None:
        with self._lock:
            entry = self._data.get(key)
            if entry is None:
                return None
            snapshot, size = entry
            if snapshot.expires_at <= datetime.now(UTC):
                del self._data[key]
                self._size -= size
                return None
            self._data.move_to_end(key)
            return snapshot

    def put(self, key: tuple, snapshot: Snapshot) -> None:
        size = len(json.dumps(snapshot.payload)) + 256
        if size > MAX_CACHE_BYTES:
            return
        with self._lock:
            if old := self._data.pop(key, None):
                self._size -= old[1]
            self._data[key] = (snapshot, size)
            self._size += size
            while self._size > MAX_CACHE_BYTES or len(self._data) > 4096:
                _, (_, removed) = self._data.popitem(last=False)
                self._size -= removed


CACHE = ResponseCache()


def valid_json_values(document: Any) -> None:
    pending = [document]
    while pending:
        value = pending.pop()
        if isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, str):
            if "\x00" in value:
                raise ValueError("Invalid text")
            value.encode("utf-8")
        elif isinstance(value, float) and not isfinite(value):
            raise ValueError("Invalid number")


def retry_delay(header: str | None, attempt: int) -> float:
    fallback = 0.5 * 2**attempt
    if not header:
        return fallback
    try:
        date = parsedate_to_datetime(header) if not header.isdecimal() else None
        requested = (date - datetime.now(UTC)).total_seconds() if date else int(header)
    except (TypeError, ValueError, OverflowError):
        return fallback
    return max(fallback, requested)


class SourceHTTP:
    def __init__(self, client: httpx.Client, *, seconds: int = 120) -> None:
        self.client = client
        self.deadline = monotonic() + seconds
        self.failures: dict[str, set[str]] = {}
        self.blocked: set[str] = set()

    def record(self, source: str, reason: str) -> None:
        self.failures.setdefault(source, set()).add(reason)

    def nvd_slot(self, keyed: bool) -> None:
        global _nvd_next_request
        with NVD_LOCK:
            now = monotonic()
            slot = max(now, _nvd_next_request)
            if slot >= self.deadline:
                raise SourceError("Request budget exhausted.")
            _nvd_next_request = slot + (0.65 if keyed else 6.1)
        if slot > now:
            sleep(slot - now)

    def request(self, source: str, method: str, url: str, **kwargs: Any) -> tuple[Any, datetime]:
        if source in self.blocked:
            raise SourceError("Source paused after a transient failure.")
        for attempt in range(3):
            remaining = self.deadline - monotonic()
            if remaining <= 0:
                raise SourceError("Request budget exhausted.")
            delay = 0.5 * 2**attempt
            try:
                if not OUTBOUND.acquire(timeout=min(remaining, 10)):
                    raise SourceError("Outbound request capacity exhausted.")
                try:
                    if source == "nvd":
                        self.nvd_slot(bool(kwargs.get("headers")))
                    remaining = self.deadline - monotonic()
                    if remaining <= 0:
                        raise SourceError("Request budget exhausted.")
                    end = min(self.deadline, monotonic() + 15)
                    with self.client.stream(
                        method, url, timeout=min(remaining, 8), **kwargs
                    ) as response:
                        status = response.status_code
                        if status in TRANSIENT:
                            reason = f"HTTP {status}."
                            delay = retry_delay(response.headers.get("Retry-After"), attempt)
                        elif status != 200:
                            if source == "nvd" and status == 403:
                                self.blocked.add(source)
                            raise SourceError(f"HTTP {status}.")
                        else:
                            body = bytearray()
                            for chunk in response.iter_bytes():
                                if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                                    raise SourceError("Response exceeds the size limit.")
                                if monotonic() > end:
                                    raise SourceError("Response exceeded the time limit.")
                                body.extend(chunk)
                            result = json.loads(body)
                            valid_json_values(result)
                            return result, datetime.now(UTC)
                finally:
                    OUTBOUND.release()
            except (ValueError, RecursionError) as exc:
                raise SourceError("Invalid JSON response.") from exc
            except httpx.TimeoutException:
                reason = "Request timed out."
            except httpx.TransportError:
                reason = "Network transport error."

            if attempt == 2 or delay > 8 or monotonic() + delay >= self.deadline:
                self.blocked.add(source)
                raise SourceError(reason)
            sleep(delay)
        raise AssertionError("Retry loop exhausted without a result.")
