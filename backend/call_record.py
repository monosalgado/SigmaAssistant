"""Opt-in record of every model call, word for word (the user, 2026-11-24: "I want to see exactly each output of each
pipeline to understand the thinking of the LLM, so we can include it also in the slides").

Off unless the environment variable SIGMA_CALL_RECORD names a file. Then each call to the local model
(OllamaLLMClient.generate, which every call goes through when LLM_PROVIDER=ollama) appends one JSON line to it: when,
the pipeline step, the model, the messages sent, the answer as it came back, the model's thinking if it gave any, and
whether the call failed, was refused or was cut at the output limit. Telemetry (backend/telemetry.py) keeps only
counts; this keeps the text.

Nothing else changes: the pipeline gets the same answer with the record on or off, and a record that cannot be
written is reported on the console and never stops a call.
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

ENV = "SIGMA_CALL_RECORD"
_lock = threading.Lock()


def record_path() -> Optional[Path]:
    """The record's file, or None when the record is off."""
    raw = os.getenv(ENV, "").strip()
    return Path(raw) if raw else None


def record_call(*, stage: Optional[str], model: str, messages: list, answer: Optional[str], temperature: float,
                json_mode: bool, latency_s: float, ok: bool = True, error: Optional[str] = None,
                output_limited: bool = False, refused: bool = False, reasoning: Optional[str] = None) -> None:
    """Append one call to the record, if the record is on."""
    path = record_path()
    if path is None:
        return
    line = {
        "at": datetime.now(timezone.utc).isoformat(),
        "stage": stage,
        "model": model,
        "temperature": temperature,
        "json_mode": json_mode,
        "latency_s": round(latency_s, 3),
        "ok": ok,
        "error": error,
        "refused": refused,
        "output_limited": output_limited,
        "messages": messages,
        "answer": answer,
        "reasoning": reasoning,
    }
    try:
        with _lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except OSError as exc:
        print(f"[call_record] could not write {path}: {exc}")
