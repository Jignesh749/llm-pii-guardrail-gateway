"""FastAPI gateway: redact -> call LLM -> re-identify -> audit.

Point internal tools at this service instead of the LLM provider. The provider
only ever sees placeholders. Set OPENAI_API_KEY to call a real model; without
it an echo model is used so the service runs offline and in CI."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Callable

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .vault import BlockedError, redact, reidentify

AUDIT_LOG = Path(os.getenv("PII_AUDIT_LOG", "audit.jsonl"))


class ChatRequest(BaseModel):
    user: str
    prompt: str
    policy: dict[str, str] | None = None


class RedactRequest(BaseModel):
    text: str
    policy: dict[str, str] | None = None


def echo_llm(prompt: str) -> str:
    return f"Summary of the request: {prompt[:400]}"


def openai_llm(prompt: str) -> str:
    r = httpx.post("https://api.openai.com/v1/chat/completions", timeout=60,
                   headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
                   json={"model": os.getenv("LLM_MODEL", "gpt-4o-mini"),
                         "messages": [{"role": "system", "content": "Placeholders like <PERSON_1> stand for real values; keep them verbatim."},
                                      {"role": "user", "content": prompt}]})
    r.raise_for_status()
    return r.json()["choices"][0]["message"]["content"]


def create_app(llm: Callable[[str], str] | None = None) -> FastAPI:
    llm = llm or (openai_llm if os.getenv("OPENAI_API_KEY") else echo_llm)
    app = FastAPI(title="LLM PII Guardrail Gateway")

    def audit(event: dict):
        with AUDIT_LOG.open("a") as f:
            f.write(json.dumps({"ts": time.time(), **event}) + "\n")

    @app.post("/redact")
    def redact_only(req: RedactRequest):
        try:
            r = redact(req.text, req.policy)
        except BlockedError as e:
            raise HTTPException(422, str(e))
        return {"redacted": r.text, "findings": r.findings}

    @app.post("/chat")
    def chat(req: ChatRequest):
        try:
            r = redact(req.prompt, req.policy)
        except BlockedError as e:
            audit({"user": req.user, "outcome": "blocked", "reason": str(e)})
            raise HTTPException(422, str(e))
        answer = llm(r.text)
        audit({"user": req.user, "outcome": "ok", "findings": r.findings})
        return {"answer": reidentify(answer, r.vault), "sent_to_llm": r.text, "entities_protected": len(r.findings)}

    @app.get("/health")
    def health():
        return {"status": "ok"}

    return app


app = create_app()
