"""HTTP API and dashboard."""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable
from dataclasses import asdict
from importlib.resources import files
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from chainsentry import __version__
from chainsentry.chain import ChainError
from chainsentry.service import EvidenceError, Sentry

MAX_UPLOAD = 10 * 1024 * 1024
_STATIC = {
    "/": ("dashboard.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}
# Alerts contain attacker-written text. The page only ever inserts it as text, and this policy
# blocks inline and third-party scripts in case that is ever broken.
_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def create_app(sentry: Sentry, api_key: str, demo: bool = False) -> FastAPI:
    if len(api_key) < 16:
        raise ValueError("The API key must have at least 16 characters")

    def authorise(x_api_key: Annotated[str, Header()] = "") -> None:
        if not hmac.compare_digest(x_api_key.encode(), api_key.encode()):
            raise HTTPException(401, "Missing or wrong API key")

    app = FastAPI(
        title="ChainSentry", version=__version__, docs_url=None, redoc_url=None, openapi_url=None
    )
    secured = [Depends(authorise)]

    @app.middleware("http")
    async def headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.update(_HEADERS)
        return response

    @app.exception_handler(EvidenceError)
    def evidence_error(_: Request, error: EvidenceError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, 409)

    @app.exception_handler(ChainError)
    def chain_error(_: Request, error: ChainError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, 502)

    for path, (name, media_type) in _STATIC.items():
        app.add_api_route(path, _static(name, media_type), methods=["GET"])

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/state", dependencies=secured)
    def state(limit: Annotated[int, Query(ge=1, le=1000)] = 200) -> dict[str, Any]:
        chain_ids = {b.id: b.chain_batch_id for b in sentry.store.batches()}
        return {
            "demo": demo,
            "contract": sentry.registry.address,
            "chain_id": sentry.registry.chain_id,
            "alert_count": sentry.store.alert_count(),
            "batches": [asdict(b) for b in sentry.store.batches()],
            "alerts": [
                {**a.data, "batch": chain_ids.get(a.batch_id) if a.batch_id else None}
                for a in sentry.store.recent_alerts(limit)
            ],
        }

    @app.post("/api/logs", dependencies=secured)
    async def logs(request: Request) -> dict[str, Any]:
        """Analyse access log lines sent as plain text."""
        body = bytearray()
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_UPLOAD:
                raise HTTPException(413, f"Send at most {MAX_UPLOAD // 1024 // 1024} MB at a time")
        lines = body.decode("utf-8", "backslashreplace").splitlines()
        result = await run_in_threadpool(sentry.ingest, lines)
        return {"events": result.events, "skipped": result.skipped, "alerts": result.alerts}

    @app.post("/api/anchor", dependencies=secured)
    def anchor() -> dict[str, Any]:
        return {"batches": [asdict(b) for b in sentry.anchor()]}

    @app.get("/api/verify", dependencies=secured)
    def verify() -> dict[str, Any]:
        result = sentry.verify()
        return {**asdict(result), "intact": result.intact}

    @app.get("/api/alerts/{alert_id}/proof", dependencies=secured)
    def proof(alert_id: str) -> dict[str, Any]:
        if sentry.store.alert(alert_id) is None:
            raise HTTPException(404, "No such alert")
        return sentry.prove(alert_id)

    if demo:
        from chainsentry.demo import tamper

        @app.post("/api/demo/tamper", dependencies=secured)
        def tamper_with_evidence() -> dict[str, str]:
            return {"alert_id": tamper(sentry.store)}

    return app


def _static(name: str, media_type: str) -> Callable[[], Response]:
    content = files("chainsentry").joinpath("static", name).read_bytes()
    return lambda: Response(content, media_type=media_type)
