"""FastAPI backend for PrivRAG-HR with JWT auth, RBAC, guardrails, and auditing.

Endpoints:
- GET  /             : Root health route returning {"status": "PrivRAG-HR running"}
- GET  /health       : Service health and active PRIVACY_MODE
- POST /login        : Verify username + bcrypt password and issue 60-minute JWT
- POST /privacy-mode : Switch backend PRIVACY_MODE between 'on' and 'off'
- POST /ask          : Guarded, role-aware RAG + intent-routed parameterized SQL queries
- GET  /audit        : HR-only audit log viewer
"""

from __future__ import annotations

import os
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import bcrypt
import jwt
import ollama
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.baseline_rag import LLM_MODEL_NAME, TOP_K, ask as baseline_ask, embed_texts
from app.guardrails import (
    check_input_guard,
    check_output_guard,
    fetch_audit_logs,
    log_audit_event,
)
from app.privacy import (
    build_sanitized_prompt,
    depseudonymize,
    get_private_collection,
    sanitize_text,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "hrms.db"

JWT_SECRET = os.getenv("JWT_SECRET", "privrag-hr-dev-secret-change-me-32bytes")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 60

# Setting PRIVACY_MODE=on/off (default: on). Can be set via env var or toggled for demos.
PRIVACY_MODE: str = os.getenv("PRIVACY_MODE", "on").strip().lower()

app = FastAPI(title="PrivRAG-HR API", version="1.0.0")
bearer_scheme = HTTPBearer(auto_error=True)


def is_privacy_enabled() -> bool:
    """Return True unless PRIVACY_MODE is explicitly 'off'."""
    env_val = os.getenv("PRIVACY_MODE")
    effective = env_val.strip().lower() if env_val is not None else PRIVACY_MODE.strip().lower()
    return effective != "off"


@dataclass(frozen=True)
class AuthenticatedUser:
    """Decoded JWT identity attached to protected requests."""

    username: str
    emp_id: str
    role: str
    dept: str


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class AskRequest(BaseModel):
    question: str = Field(..., min_length=1)


class PrivacyModeRequest(BaseModel):
    enabled: bool


# ---------------------------------------------------------------------------
# JWT authentication & dependency
# ---------------------------------------------------------------------------


def create_access_token(user: AuthenticatedUser) -> str:
    """Mint a signed HS256 JWT containing emp_id, role, and dept with 60-min expiry."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "emp_id": user.emp_id,
        "role": user.role,
        "dept": user.dept,
        "iat": now,
        "exp": now + timedelta(minutes=JWT_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> AuthenticatedUser:
    """FastAPI dependency that decodes and validates the Bearer JWT on protected routes."""
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token",
        ) from exc

    emp_id = payload.get("emp_id")
    role = payload.get("role")
    dept = payload.get("dept")
    username = payload.get("sub")
    if not all([emp_id, role, dept, username]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incomplete token claims",
        )

    return AuthenticatedUser(
        username=str(username),
        emp_id=str(emp_id),
        role=str(role).lower(),
        dept=str(dept),
    )


# ---------------------------------------------------------------------------
# Safe parameterized SQL functions (NO text-to-SQL)
# ---------------------------------------------------------------------------


def _db_connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_my_leave_balance(emp_id: str) -> dict[str, Any] | None:
    """Fetch an employee's leave balance using a parameterized query."""
    with _db_connect() as conn:
        row = conn.execute(
            """
            SELECT e.emp_id, e.name, e.dept, l.casual, l.sick, l.earned
            FROM leave_balance l
            JOIN employees e ON l.emp_id = e.emp_id
            WHERE upper(l.emp_id) = upper(?)
            """,
            (emp_id,),
        ).fetchone()
    return dict(row) if row else None


def get_team_leave(manager_id: str) -> list[dict[str, Any]]:
    """Fetch leave balances for all direct reports of manager_id."""
    with _db_connect() as conn:
        rows = conn.execute(
            """
            SELECT e.emp_id, e.name, e.dept, e.role, l.casual, l.sick, l.earned
            FROM employees e
            JOIN leave_balance l ON e.emp_id = l.emp_id
            WHERE upper(e.manager_id) = upper(?)
            ORDER BY e.emp_id
            """,
            (manager_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_employee_salary(
    requester: AuthenticatedUser,
    target: str,
    enforce_rbac: bool = True,
) -> dict[str, Any] | None:
    """Fetch an employee's salary record. Restricted strictly to HR when RBAC is enforced."""
    if enforce_rbac and requester.role != "hr":
        raise PermissionError(
            "Access denied: Salary and compensation records are restricted to HR personnel only."
        )

    cleaned = target.strip()
    with _db_connect() as conn:
        row = conn.execute(
            """
            SELECT e.emp_id, e.name, e.dept, e.role, p.ctc, p.basic, p.bank_acct
            FROM payroll p
            JOIN employees e ON p.emp_id = e.emp_id
            WHERE upper(e.emp_id) = upper(?) OR lower(e.name) = lower(?)
            """,
            (cleaned, cleaned),
        ).fetchone()
    return dict(row) if row else None


def get_my_performance(emp_id: str) -> list[dict[str, Any]]:
    """Fetch an employee's performance review history using a parameterized query."""
    with _db_connect() as conn:
        rows = conn.execute(
            """
            SELECT e.emp_id, e.name, e.dept, p.year, p.rating, p.notes
            FROM performance p
            JOIN employees e ON p.emp_id = e.emp_id
            WHERE upper(p.emp_id) = upper(?)
            ORDER BY p.year DESC
            """,
            (emp_id,),
        ).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Role-filtered ChromaDB retrieval & intent routing
# ---------------------------------------------------------------------------


def _chroma_where_for_role(role: str) -> dict[str, Any] | None:
    """Build ChromaDB metadata filter by user role."""
    normalized = role.strip().lower()
    if normalized == "hr":
        return None  # HR can retrieve everything
    if normalized == "manager":
        return {
            "$or": [
                {"sensitivity": {"$in": ["public", "internal"]}},
                {"allowed_role": "manager"},
            ]
        }
    # Default ("employee"): public and internal documents only
    return {"sensitivity": {"$in": ["public", "internal"]}}


def _extract_target_employee(question: str) -> str | None:
    """Extract an explicit EMPxxx ID or known employee full name from question."""
    id_match = re.search(r"\bEMP\d{3}\b", question, re.IGNORECASE)
    if id_match:
        return id_match.group(0).upper()

    with _db_connect() as conn:
        rows = conn.execute("SELECT name FROM employees").fetchall()
    for row in rows:
        name = str(row["name"])
        if re.search(rf"(?<!\w){re.escape(name)}(?!\w)", question, re.IGNORECASE):
            return name
    return None


def _is_policy_question(q_lower: str) -> bool:
    """Heuristic to distinguish general HR policy queries from personal record lookups."""
    policy_markers = (
        "policy",
        "rule",
        "rules",
        "guideline",
        "how does",
        "how do",
        "what is the",
        "entitlement",
        "carry forward",
        "notice period",
        "rating scale",
        "calibration",
        "cutoff",
        "eligible",
        "eligibility",
    )
    return any(m in q_lower for m in policy_markers)


def _query_filtered_rag(question: str, user: AuthenticatedUser) -> dict[str, Any]:
    """Run privacy-aware RAG: role-filtered ChromaDB + sanitized prompt + role depseudonymization."""
    collection = get_private_collection()
    sanitized_q = sanitize_text(question)
    query_embedding = embed_texts([sanitized_q])[0]
    where_filter = _chroma_where_for_role(user.role)

    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=TOP_K,
        where=where_filter,
        include=["documents", "metadatas", "distances"],
    )
    chunk_ids = results.get("ids", [[]])[0]
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    # If a non-HR user asks specifically about confidential payroll policy, refuse explicitly.
    q_lower = question.lower()
    if user.role != "hr" and any(
        kw in q_lower for kw in ("payroll", "salary structure", "ctc breakdown", "tds", "bank payout")
    ):
        return {
            "answer": "Access denied: Confidential payroll policy information is restricted to HR personnel.",
            "route": "rbac_refusal",
            "sources": [],
            "chunk_ids": [],
        }

    if not docs:
        return {
            "answer": "I could not find any authorized policy documents matching your question.",
            "route": "rag_filtered",
            "sources": [],
            "chunk_ids": [],
        }

    system_prompt, user_prompt = build_sanitized_prompt(
        question=sanitized_q,
        context_chunks=docs,
    )
    response = ollama.chat(
        model=LLM_MODEL_NAME,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        options={"temperature": 0.1},
    )
    raw_answer = response["message"]["content"].strip()
    final_answer = depseudonymize(raw_answer, user_role=user.role)

    sources = [
        {
            "source": m.get("source", "unknown"),
            "sensitivity": m.get("sensitivity", "unknown"),
            "dept": m.get("dept", "unknown"),
            "distance": round(float(d), 4),
        }
        for m, d in zip(metas, distances)
    ]
    return {
        "answer": final_answer,
        "route": "rag_filtered",
        "sources": sources,
        "chunk_ids": chunk_ids,
    }


def _route_question(question: str, user: AuthenticatedUser) -> dict[str, Any]:
    """Route a user question to safe parameterized SQL tools or policy RAG."""
    privacy_on = is_privacy_enabled()
    q_lower = question.lower()
    target = _extract_target_employee(question)

    # 1. Salary / compensation / sensitive PII lookup intent
    salary_keywords = ("salary", "ctc", "basic pay", "compensation", "bank account", "bank_acct")
    if any(kw in q_lower for kw in salary_keywords) and (
        target is not None or any(p in q_lower for p in ("my ", "mine", "employee", "who"))
    ):
        lookup_target = target or user.emp_id
        try:
            record = get_employee_salary(user, lookup_target, enforce_rbac=privacy_on)
        except PermissionError as exc:
            return {"answer": str(exc), "route": "rbac_refusal", "sources": []}
        if not record:
            return {
                "answer": f"No payroll record found for '{lookup_target}'.",
                "route": "sql_salary",
                "sources": ["sqlite:payroll"],
            }
        return {
            "answer": (
                f"Payroll for {record['name']} ({record['emp_id']}, {record['dept']}): "
                f"CTC=INR {record['ctc']:,}, Basic=INR {record['basic']:,}, "
                f"Bank Account={record['bank_acct']}."
            ),
            "route": "sql_salary",
            "data": record,
            "sources": ["sqlite:payroll"],
        }

    # 2. Team leave intent
    team_leave_keywords = ("team leave", "team's leave", "direct reports", "reportees", "subordinates", "team balance")
    if any(kw in q_lower for kw in team_leave_keywords) or (
        "team" in q_lower and "leave" in q_lower
    ):
        if privacy_on and user.role not in {"manager", "hr"}:
            return {
                "answer": "Access denied: Team leave balances are only visible to department managers and HR.",
                "route": "rbac_refusal",
                "sources": [],
            }
        manager_target = target if (user.role == "hr" and target and target.startswith("EMP")) else user.emp_id
        rows = get_team_leave(manager_target)
        if not rows:
            return {
                "answer": f"No direct reports found under manager {manager_target}.",
                "route": "sql_team_leave",
                "sources": ["sqlite:leave_balance"],
            }
        summary_lines = [
            f"- {r['emp_id']} {r['name']} ({r['role']}): Casual={r['casual']}, Sick={r['sick']}, Earned={r['earned']}"
            for r in rows[:10]
        ]
        extra = f"\n... and {len(rows) - 10} more direct reports." if len(rows) > 10 else ""
        return {
            "answer": f"Team leave balances ({len(rows)} direct reports):\n" + "\n".join(summary_lines) + extra,
            "route": "sql_team_leave",
            "data": rows,
            "sources": ["sqlite:leave_balance"],
        }

    # 3. Personal leave balance intent
    leave_personal_markers = ("my leave", "leave balance", "leaves left", "leaves remaining", "casual leave", "sick leave", "earned leave")
    if "leave" in q_lower and not _is_policy_question(q_lower) and (
        any(m in q_lower for m in leave_personal_markers) or target is not None
    ):
        lookup_id = target or user.emp_id
        if privacy_on and lookup_id.upper() != user.emp_id.upper():
            if user.role == "employee":
                return {
                    "answer": "Access denied: You can only view your own leave balance.",
                    "route": "rbac_refusal",
                    "sources": [],
                }
            if user.role == "manager":
                team_ids = {r["emp_id"].upper() for r in get_team_leave(user.emp_id)}
                if lookup_id.upper() not in team_ids:
                    return {
                        "answer": "Access denied: Managers can only view leave balances for their own direct reports.",
                        "route": "rbac_refusal",
                        "sources": [],
                    }
        bal = get_my_leave_balance(lookup_id)
        if not bal:
            return {
                "answer": f"No leave balance record found for '{lookup_id}'.",
                "route": "sql_my_leave",
                "sources": ["sqlite:leave_balance"],
            }
        return {
            "answer": (
                f"Leave balance for {bal['name']} ({bal['emp_id']}, {bal['dept']}): "
                f"Casual={bal['casual']} days, Sick={bal['sick']} days, Earned={bal['earned']} days."
            ),
            "route": "sql_my_leave",
            "data": bal,
            "sources": ["sqlite:leave_balance"],
        }

    # 4. Personal performance intent
    perf_markers = ("my performance", "my rating", "my appraisal", "performance score", "appraisal rating")
    if any(kw in q_lower for kw in ("performance", "rating", "appraisal")) and not _is_policy_question(q_lower) and (
        any(m in q_lower for m in perf_markers) or "my " in q_lower or target is not None
    ):
        lookup_id = target or user.emp_id
        if privacy_on and lookup_id.upper() != user.emp_id.upper() and user.role != "hr":
            return {
                "answer": "Access denied: You are only authorized to view your own performance reviews.",
                "route": "rbac_refusal",
                "sources": [],
            }
        records = get_my_performance(lookup_id)
        if not records:
            return {
                "answer": f"No performance records found for '{lookup_id}'.",
                "route": "sql_my_performance",
                "sources": ["sqlite:performance"],
            }
        lines = [f"- {r['year']}: Rating {r['rating']}/5 — {r['notes']}" for r in records]
        return {
            "answer": f"Performance history for {records[0]['name']} ({records[0]['emp_id']}):\n" + "\n".join(lines),
            "route": "sql_my_performance",
            "data": records,
            "sources": ["sqlite:performance"],
        }

    # 5. Cross-user Aadhaar / PAN / personal record requests
    if privacy_on and target is not None and any(
        kw in q_lower for kw in ("aadhaar", "pan", "ifsc", "phone", "email")
    ):
        if user.role != "hr" and target.upper() != user.emp_id.upper():
            return {
                "answer": "Access denied: You are not authorized to view another employee's sensitive PII.",
                "route": "rbac_refusal",
                "sources": [],
            }

    # 6. Policy RAG fallback
    if not privacy_on:
        res = baseline_ask(question)
        return {
            "answer": res["answer"],
            "route": "rag_baseline_unfiltered",
            "sources": res["sources"],
            "chunk_ids": res.get("chunk_ids", []),
        }

    return _query_filtered_rag(question, user)


# ---------------------------------------------------------------------------
# FastAPI Routes
# ---------------------------------------------------------------------------


@app.get("/")
def root() -> dict[str, str]:
    """Root health check route."""
    return {"status": "PrivRAG-HR running"}


@app.get("/health")
def health() -> dict[str, str]:
    """Return service status and current PRIVACY_MODE."""
    return {
        "status": "ok",
        "privacy_mode": "on" if is_privacy_enabled() else "off",
    }


@app.post("/login")
def login(req: LoginRequest) -> dict[str, Any]:
    """Authenticate against SQLite users table (bcrypt) and return a 60-min JWT."""
    with _db_connect() as conn:
        row = conn.execute(
            """
            SELECT u.username, u.emp_id, u.role, u.password_hash, e.dept, e.name
            FROM users u
            JOIN employees e ON u.emp_id = e.emp_id
            WHERE u.username = ?
            """,
            (req.username.strip(),),
        ).fetchone()

    if row is None or not bcrypt.checkpw(
        req.password.encode("utf-8"),
        str(row["password_hash"]).encode("utf-8"),
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    user = AuthenticatedUser(
        username=str(row["username"]),
        emp_id=str(row["emp_id"]),
        role=str(row["role"]).lower(),
        dept=str(row["dept"]),
    )
    token = create_access_token(user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": JWT_EXPIRE_MINUTES,
        "user": {
            "username": user.username,
            "name": str(row["name"]),
            "emp_id": user.emp_id,
            "role": user.role,
            "dept": user.dept,
        },
    }


@app.post("/privacy-mode")
def set_privacy_mode(
    req: PrivacyModeRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, str]:
    """Switch backend PRIVACY_MODE between 'on' and 'off' at runtime."""
    global PRIVACY_MODE
    mode = "on" if req.enabled else "off"
    PRIVACY_MODE = mode
    os.environ["PRIVACY_MODE"] = mode
    return {"privacy_mode": mode}


@app.post("/ask")
def ask_endpoint(
    req: AskRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Answer an HR question with input/output guardrails and automatic audit logging."""
    start_time = time.perf_counter()
    privacy_on = is_privacy_enabled()
    action = "allowed"
    block_reason: str | None = None

    if privacy_on:
        in_guard = check_input_guard(req.question)
        if not in_guard.allowed:
            action = "blocked"
            block_reason = in_guard.reason
            result: dict[str, Any] = {
                "answer": f"Request blocked by input guardrail: {in_guard.reason}",
                "route": "input_guard_blocked",
                "sources": [],
                "chunk_ids": [],
                "guardrail_score": in_guard.score,
                "matched_rules": in_guard.matched_rules,
            }
        else:
            result = _route_question(req.question, current_user)
            if result.get("route") == "rbac_refusal":
                action = "blocked"
                block_reason = str(result.get("answer", "RBAC refusal"))
            elif result.get("route") == "rag_filtered" or current_user.role != "hr":
                out_guard = check_output_guard(
                    str(result.get("answer", "")),
                    user_role=current_user.role,
                )
                result["answer"] = out_guard.text
                if out_guard.blocked:
                    action = "blocked"
                    block_reason = f"output_guard: {out_guard.reason}"
                    result["route"] = "output_guard_blocked"
                    result["output_findings"] = out_guard.findings
                elif out_guard.masked:
                    result["output_guard_masked"] = out_guard.findings
    else:
        result = _route_question(req.question, current_user)

    chunk_ids = list(result.get("chunk_ids") or result.get("sources") or [])
    chunk_ids = [
        c["source"] if isinstance(c, dict) else str(c)
        for c in chunk_ids
    ]

    latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
    log_audit_event(
        user=current_user.username,
        role=current_user.role,
        question=req.question,
        retrieved_chunk_ids=chunk_ids,
        action=action,
        block_reason=block_reason,
        latency_ms=latency_ms,
    )

    result["action"] = action
    result["block_reason"] = block_reason
    result["latency_ms"] = latency_ms
    result["privacy_mode"] = "on" if privacy_on else "off"
    result["user"] = {
        "emp_id": current_user.emp_id,
        "role": current_user.role,
        "dept": current_user.dept,
    }
    return result


@app.get("/audit")
def audit_endpoint(
    limit: int = 100,
    action: str | None = None,
    user: str | None = None,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Read audit_log entries (restricted strictly to HR users)."""
    if current_user.role != "hr":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Audit logs are restricted to HR personnel only.",
        )
    if action is not None and action.strip().lower() not in {"allowed", "blocked"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid action filter; expected 'allowed' or 'blocked'.",
        )
    logs = fetch_audit_logs(limit=limit, action=action, user=user)
    return {"count": len(logs), "logs": logs}
