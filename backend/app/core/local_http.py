import re

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

LOOPBACK_HOST = re.compile(r"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", re.ASCII)
READ_METHODS = {"GET", "HEAD", "OPTIONS"}


class LocalHttpBoundary:
    """Protect the unauthenticated local app and its same-origin Vite proxy."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        hosts = headers.getlist("host")
        host = hosts[0].lower() if len(hosts) == 1 else ""
        if not LOOPBACK_HOST.fullmatch(host):
            await JSONResponse({"detail": "Use a loopback host to access this local application."}, status_code=400)(
                scope, receive, send
            )
            return

        if scope["method"] not in READ_METHODS:
            scheme = scope["scheme"]
            default_port = ":443" if scheme == "https" else ":80"
            origin = f"{scheme}://{host.removesuffix(default_port)}"
            origins = headers.getlist("origin")
            fetch_sites = headers.getlist("sec-fetch-site")
            if (
                origins and origins != [origin]
                or fetch_sites and fetch_sites not in (["same-origin"], ["none"])
            ):
                await JSONResponse({"detail": "This action requires a same-origin browser request."}, status_code=403)(
                    scope, receive, send
                )
                return

        async def send_protected(message: Message) -> None:
            if message["type"] == "http.response.start":
                outgoing = MutableHeaders(scope=message)
                outgoing["X-Content-Type-Options"] = "nosniff"
                if scope["path"].startswith("/api/"):
                    outgoing["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, send_protected)
