"""Persistent chat history storage (SQLite) and cancellable async RAG job manager."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import ollama

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "hrms.db"


class GenerationCancelledError(Exception):
    """Raised internally when a user cancels an in-flight RAG/LLM request."""


def ensure_chat_tables(db_path: Path = DEFAULT_DB_PATH) -> None:
    """Create chat_sessions and chat_messages tables if they do not exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS chat_sessions (
                id         TEXT PRIMARY KEY,
                username   TEXT NOT NULL,
                title      TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_messages (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id       TEXT NOT NULL,
                role             TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
                content          TEXT NOT NULL,
                action           TEXT,
                route            TEXT,
                block_reason     TEXT,
                sources_json     TEXT,
                chunk_ids_json   TEXT,
                pii_masked_count INTEGER DEFAULT 0,
                latency_ms       REAL,
                created_at       TEXT NOT NULL,
                FOREIGN KEY (session_id) REFERENCES chat_sessions (id) ON DELETE CASCADE
            );
            """
        )
        conn.commit()


def create_chat_session(
    username: str,
    title: str = "New Conversation",
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any]:
    """Create and persist a new chat session for username."""
    ensure_chat_tables(db_path)
    sid = uuid.uuid4().hex[:16]
    now = datetime.now(timezone.utc).isoformat()
    clean_title = (title or "New Conversation").strip()[:80]
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO chat_sessions (id, username, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (sid, username, clean_title, now, now),
        )
        conn.commit()
    return {
        "id": sid,
        "username": username,
        "title": clean_title,
        "created_at": now,
        "updated_at": now,
        "message_count": 0,
    }


def list_chat_sessions(username: str, db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """List all saved chat sessions for username newest-first."""
    ensure_chat_tables(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT s.id, s.username, s.title, s.created_at, s.updated_at,
                   COUNT(m.id) AS message_count,
                   (SELECT content FROM chat_messages cm WHERE cm.session_id = s.id ORDER BY cm.id DESC LIMIT 1) AS last_message
            FROM chat_sessions s
            LEFT JOIN chat_messages m ON s.id = m.session_id
            WHERE s.username = ?
            GROUP BY s.id
            ORDER BY s.updated_at DESC
            """,
            (username,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_chat_session_messages(
    username: str,
    session_id: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> dict[str, Any] | None:
    """Fetch session metadata and all messages if owned by username."""
    ensure_chat_tables(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        sess = conn.execute(
            "SELECT * FROM chat_sessions WHERE id = ? AND username = ?",
            (session_id, username),
        ).fetchone()
        if not sess:
            return None
        msg_rows = conn.execute(
            "SELECT * FROM chat_messages WHERE session_id = ? ORDER BY id ASC",
            (session_id,),
        ).fetchall()

    messages: list[dict[str, Any]] = []
    for r in msg_rows:
        try:
            sources = json.loads(r["sources_json"] or "[]")
        except (TypeError, json.JSONDecodeError):
            sources = []
        try:
            chunk_ids = json.loads(r["chunk_ids_json"] or "[]")
        except (TypeError, json.JSONDecodeError):
            chunk_ids = []
        messages.append(
            {
                "id": r["id"],
                "role": r["role"],
                "content": r["content"],
                "action": r["action"],
                "route": r["route"],
                "block_reason": r["block_reason"],
                "sources": sources,
                "chunk_ids": chunk_ids,
                "pii_masked_count": int(r["pii_masked_count"] or 0),
                "latency_ms": r["latency_ms"],
                "created_at": r["created_at"],
            }
        )
    return {
        "session": dict(sess),
        "messages": messages,
    }


def append_chat_message(
    username: str,
    session_id: str,
    role: str,
    content: str,
    action: str | None = None,
    route: str | None = None,
    block_reason: str | None = None,
    sources: list[Any] | None = None,
    chunk_ids: list[str] | None = None,
    pii_masked_count: int = 0,
    latency_ms: float | None = None,
    db_path: Path = DEFAULT_DB_PATH,
) -> None:
    """Append a user or assistant message to a session owned by username."""
    ensure_chat_tables(db_path)
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(db_path) as conn:
        sess = conn.execute(
            "SELECT title FROM chat_sessions WHERE id = ? AND username = ?",
            (session_id, username),
        ).fetchone()
        if not sess:
            conn.execute(
                "INSERT INTO chat_sessions (id, username, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                (session_id, username, content.strip()[:60] or "New Conversation", now, now),
            )
        elif sess[0] == "New Conversation" and role == "user":
            new_title = content.strip()[:60] or "New Conversation"
            conn.execute(
                "UPDATE chat_sessions SET title = ?, updated_at = ? WHERE id = ?",
                (new_title, now, session_id),
            )
        else:
            conn.execute("UPDATE chat_sessions SET updated_at = ? WHERE id = ?", (now, session_id))

        conn.execute(
            """
            INSERT INTO chat_messages (
                session_id, role, content, action, route, block_reason,
                sources_json, chunk_ids_json, pii_masked_count, latency_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                role,
                content,
                action,
                route,
                block_reason,
                json.dumps(sources or []),
                json.dumps(chunk_ids or []),
                pii_masked_count,
                latency_ms,
                now,
            ),
        )
        conn.commit()


def delete_chat_session(
    username: str,
    session_id: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> bool:
    """Delete a chat session owned by username."""
    ensure_chat_tables(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM chat_messages WHERE session_id IN (SELECT id FROM chat_sessions WHERE id = ? AND username = ?)", (session_id, username))
        cur = conn.execute("DELETE FROM chat_sessions WHERE id = ? AND username = ?", (session_id, username))
        conn.commit()
        return cur.rowcount > 0


# ---------------------------------------------------------------------------
# In-memory Cancellable Ask Job Registry
# ---------------------------------------------------------------------------


@dataclass
class AskJob:
    request_id: str
    username: str
    question: str
    session_id: str | None
    status: str = "running"  # running | completed | cancelled | error
    partial_text: str = ""
    result: dict[str, Any] | None = None
    error: str | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


_JOBS_LOCK = threading.Lock()
_JOBS: dict[str, AskJob] = {}


def register_ask_job(username: str, question: str, session_id: str | None) -> AskJob:
    req_id = uuid.uuid4().hex[:16]
    job = AskJob(request_id=req_id, username=username, question=question, session_id=session_id)
    with _JOBS_LOCK:
        # Prune oldest completed jobs if registry grows beyond 200
        if len(_JOBS) > 200:
            done_keys = [k for k, v in _JOBS.items() if v.status != "running"][:100]
            for k in done_keys:
                _JOBS.pop(k, None)
        _JOBS[req_id] = job
    return job


def get_ask_job(request_id: str, username: str) -> AskJob | None:
    with _JOBS_LOCK:
        job = _JOBS.get(request_id)
        if job and job.username == username:
            return job
        return None


def cancel_ask_job(request_id: str, username: str) -> AskJob | None:
    with _JOBS_LOCK:
        job = _JOBS.get(request_id)
        if not job or job.username != username:
            return None
        job.cancel_event.set()
        if job.status == "running":
            job.status = "cancelled"
        return job


def stream_ollama_chat(
    model: str,
    messages: list[dict[str, str]],
    cancel_event: threading.Event | None = None,
    on_token: Callable[[str], None] | None = None,
    max_seconds: float = 45.0,
) -> str:
    """Call Ollama chat with cooperative mid-stream cancellation and bounded time budget."""
    if cancel_event is not None and cancel_event.is_set():
        raise GenerationCancelledError("Request was cancelled before LLM generation.")

    client = ollama.Client(timeout=max_seconds)
    options = {"temperature": 0.0, "seed": 42, "num_ctx": 2048, "num_predict": 140}

    try:
        if cancel_event is None and on_token is None:
            resp = client.chat(
                model=model,
                messages=messages,
                options=options,
                keep_alive="30m",
            )
            return str(resp["message"]["content"]).strip()

        chunks: list[str] = []
        started = time.monotonic()
        stream = client.chat(
            model=model,
            messages=messages,
            options=options,
            keep_alive="30m",
            stream=True,
        )
        try:
            for part in stream:
                if cancel_event is not None and cancel_event.is_set():
                    if hasattr(stream, "close"):
                        try:
                            stream.close()
                        except Exception:
                            pass
                    raise GenerationCancelledError("Request was cancelled during LLM streaming.")
                delta = str(part.get("message", {}).get("content", ""))
                if delta:
                    chunks.append(delta)
                    if on_token is not None:
                        on_token("".join(chunks))
                if (time.monotonic() - started) > max_seconds:
                    break
        finally:
            if hasattr(stream, "close"):
                try:
                    stream.close()
                except Exception:
                    pass
        text = "".join(chunks).strip()
        if not text and (time.monotonic() - started) >= max_seconds:
            raise TimeoutError("LLM generation exceeded fixed time budget.")
        return text
    except GenerationCancelledError:
        raise
    except Exception as exc:
        msg = str(exc).lower()
        if "timed out" in msg or "timeout" in type(exc).__name__.lower():
            raise TimeoutError("LLM generation timed out.") from exc
        raise
