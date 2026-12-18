"""FastAPI application entry point for the CyberTrace Recon Engine."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse

from app.engine.pipeline import execute_scan, stream_scan_events
from app.schemas import ReconRequest, ScanResult
from app.security import SSRFBlockedError

app = FastAPI(
    title="CyberTrace Recon Engine",
    version="0.2.0",
    description="Passive OSINT reconnaissance worker for CyberTrace.",
)


@app.get("/health")
async def health_check() -> dict[str, str]:
    """Return service liveness metadata."""
    return {"status": "ok", "service": "recon-python"}


@app.post("/internal/recon", response_model=ScanResult)
async def run_internal_recon(payload: ReconRequest) -> ScanResult:
    """Execute the full passive OSINT pipeline and return a validated ScanResult."""
    try:
        return await execute_scan(payload.domain)
    except (ValueError, SSRFBlockedError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/internal/recon/stream")
async def stream_internal_recon(payload: ReconRequest) -> StreamingResponse:
    """Stream 3-wave recon progress and final ScanResult as NDJSON."""

    async def _ndjson_generator() -> AsyncIterator[str]:
        async for event in stream_scan_events(payload.domain):
            clean_event = {k: v for k, v in event.items() if k != "error_type"}
            yield json.dumps(clean_event) + "\n"

    return StreamingResponse(
        _ndjson_generator(),
        media_type="application/x-ndjson",
    )
