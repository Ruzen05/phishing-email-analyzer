"""FastAPI phishing triage interface and `.eml` upload inspection endpoint."""

from __future__ import annotations

from typing import Annotated

from fastapi import FastAPI, File, UploadFile
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from phishing_email_analyzer.services.analyzer import (
    analyze_eml,
    generate_sample_phishing_eml,
)


class RawEmailPayload(BaseModel):
    """Raw RFC 5322 email string payload."""

    raw_eml: str


def create_web_app() -> FastAPI:
    """Create the FastAPI Phishing Email Analyzer studio."""
    app = FastAPI(title="Phishing Email Analyzer", version="0.1.0")

    @app.get("/", response_class=HTMLResponse)
    def home() -> str:
        sample = analyze_eml(generate_sample_phishing_eml())
        return (
            "<!doctype html><html><head><meta charset='utf-8'>"
            "<title>Phishing Email Analyzer</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;"
            "padding:0 1rem;background:#0f172a;color:#e2e8f0}.card{background:#1e293b;"
            "padding:1rem;border-radius:8px;margin:1rem 0}</style></head><body>"
            "<h1>Phishing Email Analyzer</h1>"
            "<div class='card'><p>Upload `.eml` files to <code>/api/analyze-eml</code> "
            "or POST raw RFC 5322 messages to <code>/api/analyze-raw</code>.</p>"
            f"<p>Built-in sample phishing score: <strong>{sample.risk_score}/100</strong> "
            f"({sample.verdict.upper()})</p></div></body></html>"
        )

    @app.post("/api/analyze-eml")
    async def analyze_upload(file: Annotated[UploadFile, File(...)]) -> dict[str, object]:
        raw = await file.read()
        return analyze_eml(raw).model_dump(mode="json")

    @app.post("/api/analyze-raw")
    def analyze_raw(payload: RawEmailPayload) -> dict[str, object]:
        return analyze_eml(payload.raw_eml.encode("utf-8")).model_dump(mode="json")

    return app
