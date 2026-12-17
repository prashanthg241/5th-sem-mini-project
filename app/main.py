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

import difflib
import json
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import bcrypt
import jwt
import ollama
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.baseline_rag import (
    LLM_MODEL_NAME,
    TOP_K,
    embed_texts,
    get_collection as get_baseline_collection,
    get_embedder,
)
from app.chat_manager import (
    GenerationCancelledError,
    append_chat_message,
    cancel_ask_job,
    create_chat_session,
    delete_chat_session,
    get_ask_job,
    get_chat_session_messages,
    list_chat_sessions,
    register_ask_job,
    stream_ollama_chat,
)
from app.guardrails import (
    check_input_guard,
    check_output_guard,
    fetch_audit_logs,
    log_audit_event,
)
from app.privacy import (
    build_sanitized_prompt,
    depseudonymize,
    get_analyzer,
    get_private_collection,
    sanitize_text,
)
from app.rbac import (
    UserScope,
    chroma_where_for_permissions,
    compute_user_scope,
    filter_retrieved_chunks,
    resolve_effective_role,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "hrms.db"
VISTARA_DIR = PROJECT_ROOT / "data" / "vistara"

JWT_SECRET = os.getenv("JWT_SECRET", "privrag-hr-dev-secret-change-me-32bytes")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 60

# Setting PRIVACY_MODE=on/off (default: on). Can be set via env var or toggled for demos.
PRIVACY_MODE: str = os.getenv("PRIVACY_MODE", "on").strip().lower()

app = FastAPI(title="PrivRAG-HR API", version="1.0.0")
bearer_scheme = HTTPBearer(auto_error=True)


def _warmup_rag_assets() -> None:
    """Preload embedder, Chroma collections, and Presidio NER in background after server boot."""
    try:
        get_embedder()
        get_private_collection()
        get_baseline_collection()
        get_analyzer()
    except Exception:
        pass


def _vector_cite_employee(emp_ids: list[str], privacy_on: bool) -> tuple[list[dict[str, Any]], list[str]]:
    """Retrieve matching emp__* chunks from ChromaDB so personal/hierarchy NLP answers include Vector DB citations."""
    target_cids = [f"emp__{eid.strip().upper()}" for eid in emp_ids if eid]
    if not target_cids:
        return [], []
    try:
        col = get_private_collection() if privacy_on else get_baseline_collection()
        res = col.get(ids=target_cids, include=["metadatas"])
        found_ids = list(res.get("ids") or [])
        found_metas = list(res.get("metadatas") or [])
        sources = [
            {
                "source": str((m or {}).get("source", "organizational_hierarchy.json")),
                "sensitivity": str((m or {}).get("sensitivity", "internal")),
                "dept": str((m or {}).get("dept", "all")),
                "distance": 0.0,
            }
            for m in found_metas
        ]
        return sources, found_ids
    except Exception:
        return [], []


@app.on_event("startup")
def startup_warmup() -> None:
    """Trigger background preload so first RAG query has no cold-start model load delay."""
    threading.Thread(target=_warmup_rag_assets, daemon=True, name="rag-warmup").start()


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
    session_id: str | None = None


class ChatCreateRequest(BaseModel):
    title: str = Field(default="New Conversation", max_length=120)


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
    scope: UserScope | None = None,
) -> dict[str, Any] | None:
    """Fetch an employee's salary record.

    - Every employee is authorized to view their OWN CTC/salary (`can_view_own_compensation`).
    - Viewing another colleague's salary requires `can_view_others_compensation` (HR, Finance, C-suite).
    """
    cleaned = target.strip()
    with _db_connect() as conn:
        row = conn.execute(
            """
            SELECT e.emp_id, e.name, e.dept, e.designation, e.role, p.ctc, p.basic, p.bank_acct, e.ctc_lpa
            FROM payroll p
            JOIN employees e ON p.emp_id = e.emp_id
            WHERE upper(e.emp_id) = upper(?) OR lower(e.name) = lower(?)
            """,
            (cleaned, cleaned),
        ).fetchone()

    if row is None:
        return None

    target_emp_id = str(row["emp_id"]).upper()
    is_self = target_emp_id == requester.emp_id.upper()

    if enforce_rbac:
        eff_scope = scope or compute_user_scope(requester.emp_id, requester.role, DB_PATH)
        perms = eff_scope.permissions
        if is_self:
            if not perms.get("can_view_own_compensation", True):
                raise PermissionError("Access denied: You are not authorized to view compensation details.")
        else:
            if not perms.get("can_view_others_compensation", False):
                raise PermissionError(
                    "Access denied: Viewing another colleague's salary or CTC is restricted to HR, Finance, and executive leadership."
                )

    return dict(row)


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
    """Extract an explicit EMPxxx/EMPxxxx ID or known employee full name from question."""
    id_match = re.search(r"\bEMP\d{3,4}\b", question, re.IGNORECASE)
    if id_match:
        return id_match.group(0).upper()

    with _db_connect() as conn:
        rows = conn.execute("SELECT name FROM employees").fetchall()
    for row in rows:
        name = str(row["name"])
        if re.search(rf"(?<!\w){re.escape(name)}(?!\w)", question, re.IGNORECASE):
            return name
    return None


def _exact_kb_chunk_ids(question: str, where_filter: dict[str, Any] | None = None) -> list[str]:
    """Identify deterministic ChromaDB chunk IDs for explicitly referenced entities."""
    q_upper = question.upper()
    q_lower = question.lower()
    target_ids: list[str] = []

    for emp_id in re.findall(r"\bEMP\d{3,4}\b", q_upper):
        target_ids.append(f"emp__{emp_id}")

    for pid in ("VISTA-AI", "CLOUDNEX", "SECUREX", "DATAPULSE", "FINEDGE", "NEXUS-ERP"):
        if pid in q_upper:
            target_ids.append(f"projects__{pid}__overview")
            target_ids.append(f"teams__{pid}__members_0")

    if any(k in q_lower for k in ("cto", "ceo", "coo", "chief", "headquarters", "offices", "vistara tech", "business area", "how many employees")):
        target_ids.append("company_profile__overview")
    if "ceo" in q_lower:
        target_ids.append("emp__EMP001")
    if "cto" in q_lower:
        target_ids.append("emp__EMP002")
    if "coo" in q_lower:
        target_ids.append("emp__EMP003")
    if re.search(r"\b(vp|vice president|svp|evp)\b", q_lower):
        vp_dept = _match_department_in_question(q_lower)
        desigs = ("SVP",) if re.search(r"\bsvp\b", q_lower) else (("EVP",) if re.search(r"\bevp\b", q_lower) else ("VP",))
        placeholders = ",".join("?" for _ in desigs)
        with _db_connect() as conn:
            if vp_dept:
                vp_rows = conn.execute(
                    f"SELECT emp_id FROM employees WHERE dept = ? AND designation IN ({placeholders}) ORDER BY emp_id LIMIT 10",
                    (vp_dept, *desigs),
                ).fetchall()
            else:
                vp_rows = conn.execute(
                    f"SELECT emp_id FROM employees WHERE designation IN ({placeholders}) ORDER BY emp_id LIMIT 15",
                    desigs,
                ).fetchall()
        for r in vp_rows:
            target_ids.append(f"emp__{r['emp_id']}")

    is_plural_or_band_query = (
        any(k in q_lower for k in ("band", "bands", "range", "ranges", "average", "avg"))
        or any(p in q_lower for p in ("senior software engineers", "software engineers", "associate software engineers", "technical leads", "team leads", "project managers", "engineering managers"))
    )
    if is_plural_or_band_query and any(k in q_lower for k in ("ctc", "band", "range", "package", "compensation", "salary")):
        target_ids.append("company_profile__bands_0")
        target_ids.append("company_profile__bands_1")

    if any(k in q_lower for k in ("technical lead", "project manager", "team lead", "managed by", "which projects")):
        for pid in ("VISTA-AI", "CLOUDNEX", "SECUREX", "DATAPULSE", "FINEDGE", "NEXUS-ERP"):
            target_ids.append(f"projects__{pid}__overview")
            target_ids.append(f"teams__{pid}__members_0")

    dept_id_map = {
        "Artificial Intelligence and Machine Learning": "DEPT-AIML",
        "Software Development": "DEPT-SWD",
        "Cloud Computing": "DEPT-CLD",
        "Cybersecurity": "DEPT-SEC",
        "Data Engineering": "DEPT-DATA",
        "Quality Assurance": "DEPT-QA",
        "DevOps": "DEPT-DEVOPS",
        "Human Resources": "DEPT-HR",
        "Finance and Administration": "DEPT-FIN",
        "Executive Leadership": "DEPT-EXEC",
    }
    matched_dept_name = _match_department_in_question(q_lower)
    if matched_dept_name and matched_dept_name in dept_id_map:
        target_ids.append(f"departments__{dept_id_map[matched_dept_name]}")

    # If a named employee or @vistaratech.in email is mentioned, include their exact employee chunk
    if not re.search(r"\bEMP\d{3,4}\b", q_upper):
        email_m = re.search(r"\b([\w.+-]+@[\w-]+\.[\w.-]+)\b", question)
        if email_m:
            with _db_connect() as conn:
                row = conn.execute(
                    "SELECT emp_id FROM employees WHERE lower(email) = lower(?)",
                    (email_m.group(1),),
                ).fetchone()
            if row:
                target_ids.append(f"emp__{row['emp_id']}")
        else:
            named = _extract_target_employee(question)
            if named:
                with _db_connect() as conn:
                    row = conn.execute(
                        "SELECT emp_id FROM employees WHERE lower(name) = lower(?)",
                        (named,),
                    ).fetchone()
                if row:
                    target_ids.append(f"emp__{row['emp_id']}")

    # Deduplicate preserving order
    deduped: list[str] = []
    seen: set[str] = set()
    for cid in target_ids:
        if cid not in seen:
            seen.add(cid)
            deduped.append(cid)
    return deduped


def _augment_with_exact_chunks(
    collection: Any,
    question: str,
    chunk_ids: list[str],
    docs: list[str],
    metas: list[dict[str, Any]],
    distances: list[float],
) -> tuple[list[str], list[str], list[dict[str, Any]], list[float]]:
    """Prepend exact entity chunks from the same ChromaDB collection for high-precision RAG."""
    exact_ids = _exact_kb_chunk_ids(question)
    if not exact_ids:
        return chunk_ids, docs, metas, distances

    try:
        fetched = collection.get(ids=exact_ids, include=["documents", "metadatas"])
    except Exception:
        return chunk_ids, docs, metas, distances

    f_ids = fetched.get("ids") or []
    f_docs = fetched.get("documents") or []
    f_metas = fetched.get("metadatas") or []

    merged_ids: list[str] = []
    merged_docs: list[str] = []
    merged_metas: list[dict[str, Any]] = []
    merged_dists: list[float] = []
    seen: set[str] = set()

    for cid, doc, meta in zip(f_ids, f_docs, f_metas):
        if cid not in seen and doc:
            seen.add(cid)
            merged_ids.append(cid)
            merged_docs.append(doc)
            merged_metas.append(meta or {})
            merged_dists.append(0.0)

    extra_limit = 2 if f_docs else TOP_K
    extras = 0
    for cid, doc, meta, dist in zip(chunk_ids, docs, metas, distances):
        if cid not in seen:
            seen.add(cid)
            merged_ids.append(cid)
            merged_docs.append(doc)
            merged_metas.append(meta or {})
            merged_dists.append(float(dist))
            extras += 1
            if extras >= extra_limit:
                break

    cap = min(16, len(merged_ids))
    return merged_ids[:cap], merged_docs[:cap], merged_metas[:cap], merged_dists[:cap]


_QUERY_ABBR_RULES: tuple[tuple[str, str], ...] = (
    (r"[’‘`]", "'"),
    (r"\bwhat's\b|\bwhats\b", "what is"),
    (r"\bwho's\b|\bwhos\b", "who is"),
    (r"\bwhere's\b|\bwheres\b", "where is"),
    (r"\bhow's\b", "how is"),
    (r"\bi'm\b", "i am"),
    (r"\bi've\b", "i have"),
    (r"\bcost\s+to\s+company\b", "CTC"),
    (r"\bemp[\s_-]*(?:id|code|no|num|number)s?\b", "employee id"),
    (r"\b(?:e-?mail|mail)[\s_-]*(?:id|addr|address)?\b", "email"),
    (r"\b(?:ph|mob|mobile|phone|contact)[\s_-]*(?:no|num|number)\b", "phone"),
    (r"\bmob\b", "phone"),
    (r"\btl\b", "team lead"),
    (r"\btech[\s_-]*lead\b", "technical lead"),
    (r"\bpm\b", "project manager"),
    (r"\bem\b", "engineering manager"),
    (r"\bdept\b", "department"),
    (r"\bdoj\b", "joining date"),
    (r"\bwfh\b", "work from home"),
    (r"\borganisation\b", "organization"),
    (r"\bjob\s+title\b", "designation"),
    (r"\b(?:mgr|mngr|boss|supervisor|reporting officer)\b", "manager"),
)

_COMMON_TYPOS: dict[str, str] = {
    "mt": "my",
    "mu": "my",
    "mmy": "my",
    "myy": "my",
    "ur": "your",
    "yr": "your",
    "wht": "what",
    "wat": "what",
    "whts": "what is",
    "wh": "who",
    "whr": "where",
    "slary": "salary",
    "salaray": "salary",
    "salry": "salary",
    "compnay": "company",
    "compny": "company",
    "emial": "email",
    "emai": "email",
    "aadhar": "aadhaar",
    "adhar": "aadhaar",
    "hierachy": "hierarchy",
    "hierrchy": "hierarchy",
    "heirarchy": "hierarchy",
    "projct": "project",
    "deadlin": "deadline",
    "dedline": "deadline",
    "managr": "manager",
    "manger": "manager",
    "departmnt": "department",
    "designtion": "designation",
    "emploee": "employee",
    "employe": "employee",
    "leav": "leave",
    "polcy": "policy",
}

_STOPWORDS_AND_VOCAB: set[str] = {
    # Common English words
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "could", "did", "do", "does",
    "for", "from", "get", "give", "go", "had", "has", "have", "he", "her", "hers", "him",
    "his", "how", "i", "if", "in", "into", "is", "it", "its", "know", "last", "list",
    "many", "me", "mine", "more", "much", "my", "myself", "need", "no", "not", "now", "of",
    "ok", "okay", "on", "one", "or", "our", "out", "please", "provide", "tell", "than",
    "that", "the", "their", "them", "then", "there", "these", "they", "this", "those",
    "to", "today", "under", "up", "us", "was", "we", "were", "what", "when", "where",
    "which", "who", "whom", "whose", "why", "will", "with", "would", "yes", "you", "your",
    # Common English verbs, prepositions & modifiers (prevent false-positive typo prompts)
    "about", "above", "across", "after", "allocated", "allocate", "allowed", "also",
    "always", "among", "another", "any", "anyone", "anything", "anywhere", "around",
    "ask", "asked", "asking", "assigned", "assign", "available", "based", "because",
    "been", "before", "being", "belong", "belongs", "below", "between", "both",
    "bring", "built", "call", "called", "check", "checked", "come", "comes", "coming",
    "currently", "describe", "different", "doing", "done", "during", "each", "either",
    "enough", "equal", "even", "ever", "every", "everyone", "everything", "exact",
    "exactly", "explain", "few", "find", "found", "further", "gave", "get", "getting",
    "give", "given", "gives", "giving", "goes", "going", "gone", "got", "greater",
    "handled", "handles", "handling", "having", "help", "here", "higher", "how",
    "however", "include", "includes", "including", "instead", "into", "joined",
    "just", "keep", "kind", "kindly", "knew", "known", "knows", "less", "like", "listed",
    "listing", "lists", "live", "living", "located", "long", "look", "looking", "lower",
    "made", "make", "makes", "making", "many", "may", "might", "month", "monthly",
    "most", "mostly", "much", "must", "named", "near", "need", "needed", "needs",
    "never", "new", "next", "none", "nothing", "now", "older", "only", "other",
    "others", "otherwise", "our", "ours", "over", "owned", "paid", "part", "past",
    "per", "presently", "provide", "provided", "provides", "putting", "quite",
    "rather", "really", "recently", "regarding", "related", "reported", "reports",
    "required", "running", "runs", "same", "say", "says", "see", "seeing", "seen",
    "send", "sent", "several", "shall", "she", "should", "shown", "shows", "since",
    "sitting", "some", "someone", "something", "sometimes", "soon", "stay", "staying",
    "still", "such", "summarize", "taken", "taking", "tell", "telling", "tells",
    "than", "therefore", "these", "thing", "things", "think", "though", "through",
    "throughout", "today", "together", "told", "tomorrow", "too", "took", "toward",
    "towards", "under", "understand", "until", "upon", "used", "using", "usually",
    "very", "want", "wanted", "wants", "week", "weekly", "well", "went", "wherever",
    "whether", "while", "within", "without", "worked", "working", "works", "yet",
    "yesterday", "younger", "yourself",
    # Vistara Enterprise / HR domain vocabulary
    "aadhaar", "account", "active", "administration", "ai", "all", "allowance", "am",
    "analytics", "annual", "appraisal", "assigned", "assignment", "assignments",
    "assistant", "associate", "assurance", "audit", "authority", "average", "avg", "back",
    "balance", "balances", "band", "bands", "bangalore", "bank", "basic", "benefits",
    "bengaluru", "bonus", "business", "calibration", "carry", "casual", "ceo", "chain",
    "chennai", "chief", "client", "cloud", "cloudnex", "code", "colleague", "company",
    "compensation", "complete", "compliance", "computing", "conduct", "confirm",
    "contact", "coo", "corporate", "cost", "ctc", "current", "customer", "cutoff",
    "cybersecurity", "data", "datapulse", "date", "days", "deadline", "delhi",
    "department", "departments", "dependencies", "description", "designation",
    "designations", "details", "developer", "developers", "development", "devops",
    "direct", "director", "directory", "domain", "due", "duration", "earn", "earned",
    "eligible", "eligibility", "email", "employee", "employees", "encashment", "end",
    "engineer", "engineering", "engineers", "enterprise", "entitlement", "erp", "evp",
    "executive", "exp", "experience", "finance", "finedge", "finish", "forward",
    "full", "gratuity", "guideline", "guidelines", "head", "headquarters", "hierarchy",
    "highest", "holiday", "holidays", "home", "hr", "hyderabad", "hybrid", "id", "ids",
    "ifsc", "immediate", "increment", "india", "individual", "info", "information",
    "infrastructure", "insurance", "intern", "internal", "interns", "job", "join",
    "joined", "joining", "kb", "knowledge", "lead", "leader", "leadership", "leading",
    "leads", "leave", "leaves", "left", "level", "location", "lpa", "machine",
    "learning", "managed", "management", "manager", "managers", "maternity", "member",
    "members", "ml", "mobile", "modernization", "mumbai", "name", "network", "nexus",
    "notice", "number", "office", "offices", "official", "onboarding", "organization",
    "overview", "own", "package", "pan", "paternity", "pay", "payroll", "payout",
    "peers", "performance", "period", "personal", "phase", "phone", "platform",
    "policies", "policy", "posh", "private", "probation", "production", "profile",
    "project", "projects", "pune", "pvt", "qa", "quality", "range", "ranges", "rating",
    "rbac", "record", "records", "reimbursement", "remaining", "remote", "report",
    "reportees", "reporting", "reports", "responsibilities", "responsibility",
    "restricted", "review", "reviews", "role", "roles", "roster", "rule", "rules",
    "salary", "scale", "score", "search", "securex", "security", "senior", "services",
    "show", "sick", "skills", "software", "solutions", "sponsor", "squad", "stack",
    "staff", "start", "started", "status", "structure", "subordinates", "summary",
    "svp", "tds", "team", "teammate", "teammates", "teams", "tech", "technical",
    "technology", "terms", "timeline", "title", "total", "uat", "upward", "vista",
    "vistara", "vp", "work", "working", "year", "years",
}

_KNOWN_NAME_TOKENS_CACHE: set[str] | None = None


def _known_name_tokens() -> set[str]:
    """Return cached lowercase first/last name tokens from employees table for spell-check skipping."""
    global _KNOWN_NAME_TOKENS_CACHE
    if _KNOWN_NAME_TOKENS_CACHE is None:
        tokens: set[str] = set()
        try:
            with _db_connect() as conn:
                rows = conn.execute("SELECT name FROM employees").fetchall()
            for r in rows:
                for part in re.findall(r"[A-Za-z]+", str(r["name"])):
                    tokens.add(part.lower())
        except Exception:
            pass
        _KNOWN_NAME_TOKENS_CACHE = tokens
    return _KNOWN_NAME_TOKENS_CACHE


def _normalize_query(question: str) -> str:
    """Expand contractions and standard corporate abbreviations/synonyms."""
    text = question.strip()
    for pattern, repl in _QUERY_ABBR_RULES:
        text = re.sub(pattern, repl, text, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", text).strip()


def _check_spelling_and_grammar(question: str) -> str | None:
    """Detect spelling mistakes/typos and return a 'Did you mean' clarification if found."""
    if not question or len(question.strip()) < 2:
        return None
    # Skip if message contains raw emails or explicit EMPxxx IDs only
    stripped = re.sub(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", "", question)
    stripped = re.sub(r"\bEMP\d{3,4}\b", "", stripped, flags=re.IGNORECASE)
    name_tokens = _known_name_tokens()

    changes: list[tuple[str, str]] = []
    corrected_text = question
    for m in re.finditer(r"\b([A-Za-z]{2,})\b", stripped):
        orig = m.group(1)
        low = orig.lower()
        if low in _STOPWORDS_AND_VOCAB or low in name_tokens or low in {"tl", "pm", "em", "dept", "doj", "wfh", "empid", "mob", "whatsapp", "mail", "mails", "mailid", "whats", "whos", "wheres"}:
            continue
        # Skip regular plurals/inflections whose root is known
        if (low.endswith("s") and low[:-1] in _STOPWORDS_AND_VOCAB) or (
            low.endswith("es") and low[:-2] in _STOPWORDS_AND_VOCAB
        ) or (
            low.endswith("ed") and (low[:-2] in _STOPWORDS_AND_VOCAB or low[:-1] in _STOPWORDS_AND_VOCAB)
        ) or (
            low.endswith("ing") and (low[:-3] in _STOPWORDS_AND_VOCAB or f"{low[:-3]}e" in _STOPWORDS_AND_VOCAB)
        ):
            continue
        corr: str | None = _COMMON_TYPOS.get(low)
        if corr is None and len(low) >= 4:
            matches = difflib.get_close_matches(low, _STOPWORDS_AND_VOCAB, n=1, cutoff=0.83)
            if matches:
                corr = matches[0]
        if corr and corr != low:
            changes.append((orig, corr))
            corrected_text = re.sub(rf"\b{re.escape(orig)}\b", corr, corrected_text, count=1)

    if not changes:
        return None
    clean_suggested = _normalize_query(corrected_text)
    change_desc = ", ".join(f"`{o}` -> `{c}`" for o, c in changes[:3])
    return (
        f'Did you mean: **"{clean_suggested}"**? ({change_desc})\n'
        f'Reply **"yes"** to search this, or retype your question.'
    )


def _resolve_followup_context(question: str, username: str, session_id: str | None) -> str:
    """Resolve 'yes' confirmations and anaphoric follow-ups (he/she/they/it) using chat history."""
    q_low = question.lower().strip()
    q_stripped = re.sub(r"[^\w\s]", "", q_low).strip()
    affirmations = {"yes", "yeah", "yep", "ok", "okay", "sure", "please", "please do", "go ahead", "confirm"}

    if q_stripped in affirmations:
        if not session_id:
            return "__CLARIFY_FOLLOWUP__"
        try:
            session_data = get_chat_session_messages(username, session_id, DB_PATH)
        except Exception:
            return "__CLARIFY_FOLLOWUP__"
        if not session_data:
            return "__CLARIFY_FOLLOWUP__"
        msgs = session_data.get("messages", [])[-8:]
        # 1. If the assistant just suggested a 'Did you mean: "..."' correction, run it!
        for msg in reversed(msgs):
            if msg.get("role") == "assistant":
                m_dym = re.search(r'Did you mean:\s*\*\*"([^"]+)"\*\*', str(msg.get("content", "")))
                if m_dym:
                    return m_dym.group(1).strip()
                break
        # 2. Otherwise repeat last substantive user question
        for msg in reversed(msgs):
            if msg.get("role") == "user":
                cand = str(msg.get("content", "")).strip()
                cand_clean = re.sub(r"[^\w\s]", "", cand.lower()).strip()
                if cand_clean and cand_clean not in affirmations:
                    return cand
        return "__CLARIFY_FOLLOWUP__"

    if not session_id:
        return question
    has_explicit_emp = bool(re.search(r"\bEMP\d{3,4}\b", question, re.IGNORECASE))
    has_self_ref = bool(re.search(r"\b(my|mine|i|me)\b", q_low))
    proj_pat = r"\b(VISTA-AI|CLOUDNEX|SECUREX|DATAPULSE|FINEDGE|NEXUS-ERP)\b"
    has_explicit_proj = bool(re.search(proj_pat, question, re.IGNORECASE))

    wants_emp_ref = (not has_explicit_emp and not has_self_ref) and bool(
        re.search(r"\b(he|she|him|her|his|they|them|their|this employee|that employee|same employee)\b", q_low)
    )
    wants_proj_ref = (not has_explicit_proj) and bool(
        re.search(r"\b(it|its|that project|this project|same project|the project)\b", q_low)
    )
    if not wants_emp_ref and not wants_proj_ref:
        return question

    try:
        session_data = get_chat_session_messages(username, session_id, DB_PATH)
    except Exception:
        return question
    if not session_data:
        return question

    recent = session_data.get("messages", [])[-8:]
    suffix_parts: list[str] = []
    if wants_emp_ref:
        last_emp: str | None = None
        for msg in reversed(recent):
            hits = re.findall(r"\bEMP\d{3,4}\b", str(msg.get("content", "")), re.IGNORECASE)
            if hits:
                last_emp = hits[-1].upper()
                break
        if last_emp:
            suffix_parts.append(last_emp)

    if wants_proj_ref:
        last_proj: str | None = None
        for msg in reversed(recent):
            hits = re.findall(proj_pat, str(msg.get("content", "")), re.IGNORECASE)
            if hits:
                last_proj = hits[-1].upper()
                break
        if last_proj:
            suffix_parts.append(last_proj)

    if not suffix_parts:
        return question
    return f"{question} ({' '.join(suffix_parts)})"


def _resolve_emp_id(target: str | None) -> str | None:
    """Resolve an extracted EMP ID or full employee name into canonical uppercase EMPxxx."""
    if not target:
        return None
    if re.fullmatch(r"EMP\d{3,4}", target, re.IGNORECASE):
        return target.upper()
    with _db_connect() as conn:
        row = conn.execute("SELECT emp_id FROM employees WHERE lower(name) = lower(?)", (target,)).fetchone()
    return str(row["emp_id"]).upper() if row else None


def _filter_unrelated_emp_chunks(
    chunk_ids: list[str],
    docs: list[str],
    metas: list[dict[str, Any]],
    distances: list[float],
    allowed_emp_cids: set[str],
) -> tuple[list[str], list[str], list[dict[str, Any]], list[float]]:
    """Prevent random emp__* records from contaminating unrelated or wrong-employee RAG context."""
    kept_ids: list[str] = []
    kept_docs: list[str] = []
    kept_metas: list[dict[str, Any]] = []
    kept_dists: list[float] = []
    allowed_upper = {cid.upper() for cid in allowed_emp_cids}
    for cid, doc, meta, dist in zip(chunk_ids, docs, metas, distances):
        if str(cid).startswith("emp__") and str(cid).upper() not in allowed_upper:
            continue
        kept_ids.append(cid)
        kept_docs.append(doc)
        kept_metas.append(meta)
        kept_dists.append(dist)
    return kept_ids, kept_docs, kept_metas, kept_dists


def _build_authorized_self_context(
    scope: UserScope,
    question: str,
    perms: dict[str, Any],
) -> str | None:
    """Build strictly authorized personal context for the authenticated user when querying 'my/I/me'."""
    q_low = question.lower()
    if not re.search(r"\b(my|mine|i|me|myself)\b", q_low) and scope.emp_id.lower() not in q_low:
        return None
    with _db_connect() as conn:
        row = conn.execute(
            """
            SELECT e.*, p.ctc, p.basic, p.bank_acct
            FROM employees e
            LEFT JOIN payroll p ON e.emp_id = p.emp_id
            WHERE e.emp_id = ?
            """,
            (scope.emp_id,),
        ).fetchone()
    if not row:
        return None

    mgr_str = "Board of Directors"
    if row["manager_id"]:
        with _db_connect() as conn:
            mr = conn.execute("SELECT name, designation FROM employees WHERE emp_id = ?", (row["manager_id"],)).fetchone()
        if mr:
            mgr_str = f"{mr['name']} ({row['manager_id']}, {mr['designation']})"

    masked_aadhaar = f"XXXX-XXXX-{str(row['aadhaar'])[-4:]}"
    lines = [f"Authenticated Employee: {row['emp_id']} ({row['name']}, {row['designation']}, {row['dept']})"]

    asks_for_other_role = any(
        re.search(rf"\b{t}\b", q_low)
        for t in (
            "team lead", "manager", "reporting manager", "project manager", "technical lead",
            "department head", "ceo", "cto", "coo", "evp", "svp", "vp", "director",
            "hr manager", "finance manager", "colleague", "teammate",
        )
    )
    wants_broad = (not asks_for_other_role) and any(
        k in q_low for k in ("my profile", "my details", "personal info", "personal data", "my info", "my data", "my record", "about me")
    )
    if (not asks_for_other_role) and (wants_broad or any(k in q_low for k in ("email", "contact"))):
        lines.append(f"Official Email: {row['email']}")
    if (not asks_for_other_role) and (wants_broad or any(k in q_low for k in ("phone", "mobile", "contact"))):
        lines.append(f"Phone: {row['phone']}")
    if (not asks_for_other_role) and (wants_broad or any(k in q_low for k in ("pan", "aadhaar", "ifsc"))):
        id_parts = []
        if wants_broad or "pan" in q_low:
            id_parts.append(f"PAN: {row['pan']}")
        if wants_broad or "aadhaar" in q_low:
            id_parts.append(f"Masked Aadhaar: {masked_aadhaar}")
        if wants_broad or "ifsc" in q_low:
            id_parts.append(f"IFSC: {row['ifsc']}")
        lines.append(" | ".join(id_parts))
    if wants_broad or any(k in q_low for k in ("office", "location", "joining", "experience")):
        lines.append(f"Office Location: {row['office_location']} | Joining Date: {row['joining_date']} ({row['experience_years']} yrs exp)")

    proj_ids = _parse_json_col(row["current_projects"])
    if wants_broad or any(k in q_low for k in ("manager", "team lead", "reporting", "hierarchy", "project", "deadline", "assigned", "allocated", "working on")):
        lines.append(f"Immediate Reporting Manager (Team Lead / Line Manager): {mgr_str}")
        lines.append(f"Assigned Projects: {', '.join(proj_ids) if proj_ids else 'None'}")
    if proj_ids and any(k in q_low for k in ("project", "deadline", "project manager", "technical lead", "team lead", "client", "stack", "assigned", "allocated", "working on")):
        with _db_connect() as conn:
            placeholders = ",".join("?" for _ in proj_ids)
            p_rows = conn.execute(
                f"""
                SELECT p.project_id, p.name, p.status, p.start_date, p.end_date, p.client_name,
                       p.project_manager_id, pm.name AS pm_name,
                       p.technical_lead_id, tl.name AS tl_name,
                       p.team_lead_id, lead.name AS lead_name
                FROM projects p
                LEFT JOIN employees pm ON p.project_manager_id = pm.emp_id
                LEFT JOIN employees tl ON p.technical_lead_id = tl.emp_id
                LEFT JOIN employees lead ON p.team_lead_id = lead.emp_id
                WHERE p.project_id IN ({placeholders})
                """,
                proj_ids,
            ).fetchall()
        for pr in p_rows:
            lines.append(
                f"Assigned Project {pr['project_id']} ({pr['name']}): "
                f"Status={pr['status']} | Start Date={pr['start_date']} | Deadline (End Date)={pr['end_date']} | "
                f"Client={pr['client_name']} | "
                f"Project Manager={pr['pm_name']} ({pr['project_manager_id']}) | "
                f"Technical Lead={pr['tl_name']} ({pr['technical_lead_id']}) | "
                f"Team Lead={pr['lead_name']} ({pr['team_lead_id']})."
            )
    if wants_broad or "skill" in q_low:
        lines.append(f"Skills: {', '.join(_parse_json_col(row['skills']))}")

    comp_terms = ("ctc", "salary", "basic", "compensation", "bank", "pay", "lpa", "package")
    if (not asks_for_other_role) and perms.get("can_view_own_compensation", True) and (wants_broad or any(k in q_low for k in comp_terms)):
        ctc_inr = row["ctc"] if row["ctc"] is not None else int(float(row["ctc_lpa"]) * 100_000)
        basic_inr = row["basic"] if row["basic"] is not None else int(ctc_inr * 0.5)
        bank_acct = row["bank_acct"] or "N/A"
        lines.append(
            f"Own Compensation: CTC = {row['ctc_lpa']} LPA (INR {ctc_inr:,}), "
            f"Basic Pay = INR {basic_inr:,}, Bank Account = {bank_acct}."
        )

    if "leave" in q_low:
        bal = get_my_leave_balance(scope.emp_id)
        if bal:
            lines.append(f"Leave Balances: Casual={bal['casual']} days, Sick={bal['sick']} days, Earned={bal['earned']} days.")

    if any(k in q_low for k in ("performance", "rating", "appraisal")):
        recs = get_my_performance(scope.emp_id)
        if recs:
            perf_str = "; ".join(f"{r['year']}: {r['rating']}/5 ({r['notes']})" for r in recs)
            lines.append(f"Performance History: {perf_str}")

    return "\n".join(lines)


def _build_authorized_target_context(
    target_emp_id: str,
    question: str,
    perms: dict[str, Any],
) -> str | None:
    """Attach strictly RBAC-authorized SQLite attributes for a queried colleague (e.g. HR asking EMP105 CTC/email)."""
    q_low = question.lower()
    want_comp = bool(perms.get("can_view_others_compensation", False)) and any(
        k in q_low for k in ("ctc", "salary", "basic", "compensation", "bank", "pay", "lpa", "package")
    )
    want_work_email = any(k in q_low for k in ("email", "details", "profile"))
    want_sensitive_pii = perms.get("can_view_pii") == "hr_only" and any(
        k in q_low for k in ("phone", "pan", "aadhaar", "ifsc", "contact", "details", "profile")
    )
    if not want_comp and not want_work_email and not want_sensitive_pii:
        return None
    with _db_connect() as conn:
        row = conn.execute(
            """
            SELECT e.*, p.ctc, p.basic, p.bank_acct
            FROM employees e
            LEFT JOIN payroll p ON e.emp_id = p.emp_id
            WHERE upper(e.emp_id) = upper(?)
            """,
            (target_emp_id,),
        ).fetchone()
    if not row:
        return None
    parts = [f"Authorized Target Record ({row['emp_id']} — {row['name']}):"]
    if want_sensitive_pii:
        masked_aadhaar = f"XXXX-XXXX-{str(row['aadhaar'])[-4:]}"
        parts.append(
            f"Official Email: {row['email']} | Phone: {row['phone']} | "
            f"PAN: {row['pan']} | Masked Aadhaar: {masked_aadhaar} | IFSC: {row['ifsc']}"
        )
    elif want_work_email:
        parts.append(f"Official Work Email: {row['email']}")
    if want_comp:
        ctc_inr = row["ctc"] if row["ctc"] is not None else int(float(row["ctc_lpa"]) * 100_000)
        basic_inr = row["basic"] if row["basic"] is not None else int(ctc_inr * 0.5)
        bank_acct = row["bank_acct"] or "N/A"
        parts.append(
            f"Compensation: CTC = {row['ctc_lpa']} LPA (INR {ctc_inr:,}), "
            f"Basic Pay = INR {basic_inr:,}, Bank Account = {bank_acct}."
        )
    return "\n".join(parts)


def _is_policy_question(q_lower: str) -> bool:
    """Heuristic to distinguish general HR policy queries from personal record lookups."""
    policy_markers = (
        "policy",
        "policies",
        "rule",
        "rules",
        "guideline",
        "how does",
        "how do",
        "what is the",
        "entitlement",
        "carry forward",
        "encashment",
        "notice period",
        "probation",
        "gratuity",
        "posh",
        "maternity",
        "paternity",
        "rating scale",
        "calibration",
        "cutoff",
        "eligible",
        "eligibility",
    )
    return any(m in q_lower for m in policy_markers)


def _query_filtered_rag(
    question: str,
    user: AuthenticatedUser,
    scope: UserScope | None = None,
    cancel_event: threading.Event | None = None,
    on_token: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run privacy-aware RAG with pre-LLM permission filtering and cooperative cancellation."""
    if cancel_event is not None and cancel_event.is_set():
        raise GenerationCancelledError("Request cancelled.")

    eff_scope = scope or compute_user_scope(user.emp_id, user.role, DB_PATH)
    perms = eff_scope.permissions
    collection = get_private_collection()
    sanitized_q = sanitize_text(question)
    query_embedding = embed_texts([sanitized_q])[0]
    where_filter = chroma_where_for_permissions(perms, eff_scope.role)

    q_lower = question.lower()
    allowed_sens = set(perms.get("allowed_rag_sensitivities") or ["public", "internal"])
    if "confidential" not in allowed_sens and any(
        kw in q_lower for kw in ("payroll", "salary structure", "ctc breakdown", "tds", "bank payout")
    ):
        return {
            "answer": "Access denied: Confidential payroll policy information is restricted to HR, Finance, and executive leadership.",
            "route": "rbac_refusal",
            "sources": [],
            "chunk_ids": [],
        }

    is_comp_policy = any(
        k in q_lower for k in ("increment", "appraisal", "reimbursement", "allowance", "gratuity", "bonus", "encashment", "policy")
    )
    is_allowed_plural_band = (
        any(k in q_lower for k in ("band", "bands", "range", "ranges", "average", "avg"))
        or any(p in q_lower for p in ("senior software engineers", "software engineers", "associate software engineers", "technical leads", "team leads", "project managers", "engineering managers"))
    )
    restricted_titles = (
        "ceo", "cto", "coo", "evp", "svp", "vp", "director", "department head",
        "hr manager", "finance manager", "manager", "team lead", "colleague", "teammate",
    )
    mentions_restricted_role = any(re.search(rf"\b{t}\b", q_lower) for t in restricted_titles)
    target_emp_id = _resolve_emp_id(_extract_target_employee(question))
    has_self_ref = bool(re.search(r"\b(my|mine|i|me|myself)\b", q_lower)) or (
        target_emp_id is not None and target_emp_id.upper() == eff_scope.emp_id.upper()
    )

    if not perms.get("can_view_others_compensation", False) and not is_comp_policy and any(
        kw in q_lower for kw in ("ctc", "salary", "compensation", "lpa", "package", "basic pay", "bank account")
    ):
        if mentions_restricted_role or (target_emp_id and target_emp_id.upper() != eff_scope.emp_id.upper()) or (not has_self_ref and not is_allowed_plural_band):
            return {
                "answer": f"Access denied: Role '{eff_scope.role}' is only authorized to view your own compensation (for example: 'What is my CTC?').",
                "route": "rbac_refusal",
                "sources": [],
                "chunk_ids": [],
            }

    exact_ids = _exact_kb_chunk_ids(question, where_filter=where_filter)
    allowed_emp_cids = {cid for cid in exact_ids if cid.startswith("emp__")}
    if target_emp_id:
        allowed_emp_cids.add(f"emp__{target_emp_id}")
    if has_self_ref:
        allowed_emp_cids.add(f"emp__{eff_scope.emp_id}")

    eff_where: dict[str, Any] | None = where_filter
    is_team_proj_q = any(
        k in q_lower
        for k in ("project", "team", "member", "lead", "stack", "client", "deadline", "vista-ai", "cloudnex", "securex", "datapulse", "finedge", "nexus-erp")
    )
    if target_emp_id is None:
        excluded_sources = ["organizational_hierarchy.json"] if is_team_proj_q else ["organizational_hierarchy.json", "teams.json"]
        non_emp_filter: dict[str, Any] = {"source": {"$nin": excluded_sources}}
        eff_where = {"$and": [where_filter, non_emp_filter]} if where_filter is not None else non_emp_filter

    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=max(TOP_K, 4),
        where=eff_where,
        include=["documents", "metadatas", "distances"],
    )
    if cancel_event is not None and cancel_event.is_set():
        raise GenerationCancelledError("Request cancelled.")

    chunk_ids = results.get("ids", [[]])[0]
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    chunk_ids, docs, metas, distances = _augment_with_exact_chunks(
        collection, question, chunk_ids, docs, metas, distances
    )
    # Also fetch authenticated user's own emp__ and assigned project chunks from ChromaDB when asking 'my/I/me'
    if has_self_ref:
        self_cids = [f"emp__{eff_scope.emp_id}"] + [f"projects__{pid}__overview" for pid in eff_scope.assigned_projects]
        missing_self = [cid for cid in self_cids if cid not in chunk_ids]
        if missing_self:
            try:
                got_self = collection.get(ids=missing_self, include=["documents", "metadatas"])
                for cid, doc, meta in zip(got_self.get("ids", []), got_self.get("documents", []), got_self.get("metadatas", [])):
                    if doc:
                        chunk_ids.insert(0, cid)
                        docs.insert(0, doc)
                        metas.insert(0, meta or {})
                        distances.insert(0, 0.0)
            except Exception:
                pass

    chunk_ids, docs, metas, distances = _filter_unrelated_emp_chunks(
        chunk_ids, docs, metas, distances, allowed_emp_cids=allowed_emp_cids
    )
    chunk_ids, docs, metas, distances = filter_retrieved_chunks(
        chunk_ids, docs, metas, distances, perms
    )
    if not perms.get("can_view_others_compensation", False) and not is_comp_policy and (not is_allowed_plural_band or mentions_restricted_role):
        filtered = [
            (cid, d, m, dist)
            for cid, d, m, dist in zip(chunk_ids, docs, metas, distances)
            if not (cid.startswith("company_profile__bands") or re.search(r"\b\d+(?:\.\d+)?\s*LPA\b", d, re.IGNORECASE))
        ]
        chunk_ids = [x[0] for x in filtered]
        docs = [x[1] for x in filtered]
        metas = [x[2] for x in filtered]
        distances = [x[3] for x in filtered]

    self_ctx_block = _build_authorized_self_context(eff_scope, question, perms) if has_self_ref else None
    target_ctx_block = (
        _build_authorized_target_context(target_emp_id, question, perms)
        if target_emp_id and target_emp_id.upper() != eff_scope.emp_id.upper()
        else None
    )
    extra_auth_blocks = [b for b in (self_ctx_block, target_ctx_block) if b]
    has_relevant_exact = bool(exact_ids) or bool(extra_auth_blocks)
    min_dist = min((float(d) for d in distances), default=1.0)
    if (not docs and not extra_auth_blocks) or (not has_relevant_exact and min_dist > 0.72):
        return {
            "answer": "No matching information was found in the authorized Vistara Tech Solutions knowledge base for your query.",
            "route": "rag_not_found",
            "sources": [],
            "chunk_ids": [],
        }

    has_corporate_kb = any((m or {}).get("doc_type") == "corporate_kb" for m in metas)
    use_name_sanitization = not has_corporate_kb and not extra_auth_blocks
    # Keep LLM prompt compact while preserving project chunks and multi-VP answers
    is_vp_q = bool(re.search(r"\b(vp|vice president|svp|evp)\b", q_lower))
    if is_vp_q:
        prompt_docs = [d.split("Office Location:")[0].strip()[:160] for d in docs[:7]]
    elif self_ctx_block and is_team_proj_q:
        # Keep only self/project vector chunks (drop unrelated PDF chunks that distract the 3B model)
        self_proj_docs = [
            d[:600] for cid, d in zip(chunk_ids, docs)
            if cid.startswith("emp__") or cid.startswith("projects__")
        ]
        prompt_docs = self_proj_docs[:2] if self_proj_docs else [d[:600] for d in docs[:2]]
    elif self_ctx_block:
        prompt_docs = [d[:600] for d in docs[:1]]
    else:
        prompt_docs = [d[:950] for d in docs[:3]]

    system_prompt, user_prompt = build_sanitized_prompt(
        question=question if not use_name_sanitization else sanitized_q,
        context_chunks=prompt_docs,
        sanitize_names=use_name_sanitization,
    )
    if extra_auth_blocks:
        joined_auth = "\n\n---\n\n".join(extra_auth_blocks)
        user_prompt = user_prompt.replace(
            "Reference Documents:\n",
            f"Reference Documents:\n{joined_auth}\n\n---\n\n",
            1,
        )
    identity_hint = (
        f" If the User Question uses 'my', 'I', or 'me', answer for authenticated employee {eff_scope.emp_id} "
        f"using the Authenticated Employee record and Reference Documents."
        if self_ctx_block
        else ""
    )
    vp_hint = (
        " List all VPs/SVPs/EVPs present in the Reference Documents concisely with their Name, EMP ID, Designation, and Department."
        if is_vp_q
        else ""
    )
    system_prompt = (
        f"{system_prompt}{identity_hint}{vp_hint} "
        "Answer ONLY what is specifically asked, concisely and accurately, with no extra or unrelated details. "
        "If the Reference Documents do not contain the specific information asked, say clearly that it was not found."
    )
    try:
        raw_answer = stream_ollama_chat(
            model=LLM_MODEL_NAME,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            cancel_event=cancel_event,
            on_token=on_token,
            max_seconds=45.0,
        )
    except TimeoutError:
        if extra_auth_blocks:
            raw_answer = "\n".join(extra_auth_blocks)
        elif is_vp_q and prompt_docs:
            raw_answer = "\n".join(f"- {d}" for d in prompt_docs)
        else:
            raw_answer = docs[0].strip()[:420] if docs else "Request timed out."
    final_answer = (
        depseudonymize(raw_answer, user_role=eff_scope.role)
        if use_name_sanitization
        else raw_answer
    )

    sources = [
        {
            "source": m.get("source", "unknown"),
            "sensitivity": m.get("sensitivity", "unknown"),
            "dept": m.get("dept", "unknown"),
            "distance": round(float(d), 4),
        }
        for m, d in zip(metas, distances)
    ]
    is_self_route = bool(self_ctx_block) and (target_emp_id is None or target_emp_id.upper() == eff_scope.emp_id.upper())
    return {
        "answer": final_answer,
        "route": "rag_self_authorized" if is_self_route else "rag_filtered",
        "sources": sources,
        "chunk_ids": chunk_ids,
    }


def _query_baseline_rag_enhanced(
    question: str,
    cancel_event: threading.Event | None = None,
    on_token: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Run Privacy-OFF baseline RAG with exact entity chunk augmentation and cancellation."""
    if cancel_event is not None and cancel_event.is_set():
        raise GenerationCancelledError("Request cancelled.")
    collection = get_baseline_collection()
    target_emp_id = _resolve_emp_id(_extract_target_employee(question))
    exact_ids = _exact_kb_chunk_ids(question)
    allowed_emp_cids = {cid for cid in exact_ids if cid.startswith("emp__")}
    if target_emp_id:
        allowed_emp_cids.add(f"emp__{target_emp_id}")
    is_team_proj_q = any(
        k in question.lower()
        for k in ("project", "team", "member", "lead", "stack", "client", "deadline", "vista-ai", "cloudnex", "securex", "datapulse", "finedge", "nexus-erp")
    )
    eff_where: dict[str, Any] | None = (
        {"source": {"$nin": ["organizational_hierarchy.json"] if is_team_proj_q else ["organizational_hierarchy.json", "teams.json"]}}
        if target_emp_id is None
        else None
    )

    query_embedding = embed_texts([question])[0]
    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=max(TOP_K, 4),
        where=eff_where,
        include=["documents", "metadatas", "distances"],
    )
    chunk_ids = results.get("ids", [[]])[0]
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    chunk_ids, docs, metas, distances = _augment_with_exact_chunks(
        collection, question, chunk_ids, docs, metas, distances
    )
    chunk_ids, docs, metas, distances = _filter_unrelated_emp_chunks(
        chunk_ids, docs, metas, distances, allowed_emp_cids=allowed_emp_cids
    )
    context_blocks: list[str] = []
    sources: list[dict[str, Any]] = []
    for doc, meta, dist in zip(docs, metas, distances):
        source_name = meta.get("source", "unknown")
        sensitivity = meta.get("sensitivity", "unknown")
        dept = meta.get("dept", "unknown")
        context_blocks.append(f"[Source: {source_name} | Sensitivity: {sensitivity} | Dept: {dept}]\n{doc}")
        sources.append(
            {
                "source": source_name,
                "sensitivity": sensitivity,
                "dept": dept,
                "distance": round(float(dist), 4),
            }
        )
    system_prompt = (
        "You are the Enterprise Knowledge Assistant for Vistara Tech Solutions Pvt. Ltd. "
        "The Reference Documents below were retrieved automatically from the corporate database (the user did NOT write them). "
        "Answer ONLY the User Question accurately and concisely using ONLY the Reference Documents, with nothing extra, and never say the user provided a list."
    )
    user_prompt = (
        f"Reference Documents:\n{chr(10).join(context_blocks[:3])}\n\n"
        f"User Question: {question}\n\n"
        f"Direct Answer (only what was asked):"
    )
    try:
        answer = stream_ollama_chat(
            model=LLM_MODEL_NAME,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            cancel_event=cancel_event,
            on_token=on_token,
            max_seconds=45.0,
        )
    except TimeoutError:
        answer = docs[0].strip()[:420] if docs else "I could not complete the request within the response time limit."
    return {
        "answer": answer,
        "sources": sources,
        "chunk_ids": chunk_ids,
    }


def _match_department_in_question(q_lower: str) -> str | None:
    dept_aliases: tuple[tuple[str, str], ...] = (
        ("artificial intelligence", "Artificial Intelligence and Machine Learning"),
        ("machine learning", "Artificial Intelligence and Machine Learning"),
        ("ai & ml", "Artificial Intelligence and Machine Learning"),
        ("aiml", "Artificial Intelligence and Machine Learning"),
        ("dept-aiml", "Artificial Intelligence and Machine Learning"),
        ("ai department", "Artificial Intelligence and Machine Learning"),
        ("department ai", "Artificial Intelligence and Machine Learning"),
        ("dept ai", "Artificial Intelligence and Machine Learning"),
        ("software development", "Software Development"),
        ("dept-swd", "Software Development"),
        ("cloud computing", "Cloud Computing"),
        ("dept-cld", "Cloud Computing"),
        ("cloud department", "Cloud Computing"),
        ("cybersecurity", "Cybersecurity"),
        ("dept-sec", "Cybersecurity"),
        ("security department", "Cybersecurity"),
        ("data engineering", "Data Engineering"),
        ("dept-data", "Data Engineering"),
        ("data department", "Data Engineering"),
        ("quality assurance", "Quality Assurance"),
        ("dept-qa", "Quality Assurance"),
        ("qa department", "Quality Assurance"),
        ("devops", "DevOps"),
        ("dept-devops", "DevOps"),
        ("human resources", "Human Resources"),
        ("dept-hr", "Human Resources"),
        ("hr department", "Human Resources"),
        ("hr departments", "Human Resources"),
        ("department hr", "Human Resources"),
        ("finance and administration", "Finance and Administration"),
        ("dept-fin", "Finance and Administration"),
        ("finance", "Finance and Administration"),
        ("executive leadership", "Executive Leadership"),
        ("dept-exec", "Executive Leadership"),
    )
    for alias, canonical in dept_aliases:
        if alias in q_lower:
            return canonical
    # Short code fallback (HR / QA / AI / SWD) when paired with department/roster words
    if re.search(r"\b(department|departments|employees|employee|roster|staff|members|list|details|head)\b", q_lower):
        if re.search(r"\bhr\b", q_lower):
            return "Human Resources"
        if re.search(r"\bqa\b", q_lower):
            return "Quality Assurance"
        if re.search(r"\bai\b", q_lower):
            return "Artificial Intelligence and Machine Learning"
        if re.search(r"\bswd\b", q_lower):
            return "Software Development"
        if re.search(r"\bexec\b", q_lower):
            return "Executive Leadership"
    return None


def _try_fast_keyword_route(
    question: str,
    user: AuthenticatedUser,
    scope: UserScope,
    target: str | None,
    privacy_on: bool,
) -> dict[str, Any] | None:
    """Fast deterministic keyword & identifier matching (<5ms) before invoking LLM RAG."""
    q_lower = question.lower().strip()
    perms = scope.permissions

    # A. Self-identity & own personal info queries ("what is my id", "what is my email id", "my phone", "my pan", etc.)
    is_self_target = target is None or str(target).upper() == scope.emp_id.upper()
    self_markers = (
        "my id",
        "my emp id",
        "my employee id",
        "my email",
        "my official email",
        "my phone",
        "my mobile",
        "my contact",
        "my pan",
        "my aadhaar",
        "my aadhar",
        "my ifsc",
        "my personal",
        "my info",
        "my details",
        "my data",
        "my record",
        "my designation",
        "my role",
        "my department",
        "my dept",
        "my office",
        "my location",
        "my joining date",
        "my joining",
        "my experience",
        "my skills",
        "my profile",
        "my project",
        "my projects",
        "my current project",
        "which project am i",
        "what project am i",
        "who am i",
        "what is my name",
    )
    self_regex = (
        r"\bmy\s+(?:own\s+)?(?:employee\s+id|emp\s*id|id|email|phone|pan|aadhaar|ifsc|"
        r"personal|info|details|data|record|designation|role|department|office|"
        r"location|joining\s+date|experience|skills|profile|projects?)\b"
    )
    if is_self_target and (any(m in q_lower for m in self_markers) or re.search(self_regex, q_lower)):
        with _db_connect() as conn:
            row = conn.execute("SELECT * FROM employees WHERE emp_id = ?", (scope.emp_id,)).fetchone()
        if row:
            mgr_name = "Board of Directors"
            if row["manager_id"]:
                with _db_connect() as conn:
                    mr = conn.execute("SELECT name, designation FROM employees WHERE emp_id = ?", (row["manager_id"],)).fetchone()
                if mr:
                    mgr_name = f"{mr['name']} ({row['manager_id']}, {mr['designation']})"
            skills = ", ".join(_parse_json_col(row["skills"]))
            proj_list = _parse_json_col(row["current_projects"])
            projs = ", ".join(proj_list)
            masked_aadhaar = f"XXXX-XXXX-{str(row['aadhaar'])[-4:]}"

            # Return ONLY the exact fields requested unless the user asked for their full profile
            requested: list[tuple[str, str]] = []
            if re.search(r"\b(employee id|my id|emp id)\b", q_lower):
                requested.append(("Employee ID", f"`{row['emp_id']}`"))
            if re.search(r"\b(my name)\b", q_lower):
                requested.append(("Name", str(row["name"])))
            if re.search(r"\bemail\b", q_lower):
                requested.append(("Official Email", f"`{row['email']}`"))
            if re.search(r"\bphone\b", q_lower):
                requested.append(("Phone", f"`{row['phone']}`"))
            if re.search(r"\bpan\b", q_lower):
                requested.append(("PAN", f"`{row['pan']}`"))
            if re.search(r"\baadhaar\b", q_lower):
                requested.append(("Aadhaar (Masked)", f"`{masked_aadhaar}`"))
            if re.search(r"\bifsc\b", q_lower):
                requested.append(("IFSC", f"`{row['ifsc']}`"))
            if re.search(r"\b(designation|role)\b", q_lower):
                requested.append(("Designation", f"{row['designation']} (System Role: `{scope.role}`)"))
            if re.search(r"\bdepartment\b", q_lower):
                requested.append(("Department", str(row["dept"])))
            if re.search(r"\b(office|location)\b", q_lower):
                requested.append(("Office Location", str(row["office_location"])))
            if re.search(r"\bjoining\b", q_lower):
                requested.append(("Joining Date", str(row["joining_date"])))
            if re.search(r"\bexperience\b", q_lower):
                requested.append(("Experience", f"{row['experience_years']} years"))
            if re.search(r"\bskills?\b", q_lower):
                requested.append(("Skills", skills))
            if re.search(r"\bprojects?\b", q_lower):
                if proj_list:
                    with _db_connect() as conn:
                        placeholders = ",".join("?" for _ in proj_list)
                        p_rows = conn.execute(
                            f"""
                            SELECT project_id, name, status, client_name, start_date, end_date,
                                   technology_stack, project_manager_id, technical_lead_id, team_lead_id
                            FROM projects
                            WHERE project_id IN ({placeholders})
                            """,
                            proj_list,
                        ).fetchall()
                    if any(k in q_lower for k in ("deadline", "end date", "due date", "due", "timeline", "completion", "finish", "when does", "start date", "duration")):
                        proj_label = "Project Deadline"
                        proj_summary = "; ".join(
                            f"**{pr['end_date']}** for **{pr['project_id']}** (Start Date: {pr['start_date']}, Status: {pr['status']})"
                            for pr in p_rows
                        ) or projs
                    elif "client" in q_lower or "customer" in q_lower:
                        proj_label = "Project Client"
                        proj_summary = "; ".join(f"**{pr['project_id']}** — {pr['client_name']}" for pr in p_rows) or projs
                    elif any(k in q_lower for k in ("tech stack", "technology", "stack")):
                        proj_label = "Project Tech Stack"
                        proj_summary = "; ".join(
                            f"**{pr['project_id']}** — {', '.join(_parse_json_col(pr['technology_stack']))}"
                            for pr in p_rows
                        ) or projs
                    elif "status" in q_lower or "phase" in q_lower:
                        proj_label = "Project Status"
                        proj_summary = "; ".join(f"**{pr['project_id']}** — {pr['status']}" for pr in p_rows) or projs
                    elif any(k in q_lower for k in ("lead", "manager")):
                        proj_label = "Project Leadership"
                        proj_summary = "; ".join(
                            f"**{pr['project_id']}** — PM: `{pr['project_manager_id']}`, Tech Lead: `{pr['technical_lead_id']}`, TL: `{pr['team_lead_id']}`"
                            for pr in p_rows
                        ) or projs
                    else:
                        proj_label = "Current Projects"
                        proj_summary = "; ".join(
                            f"**{pr['project_id']}** ({pr['name']}, {pr['status']})"
                            for pr in p_rows
                        ) or projs
                else:
                    proj_label = "Current Projects"
                    proj_summary = "None"
                requested.append((proj_label, proj_summary))

            wants_full_profile = any(
                k in q_lower for k in ("my profile", "my details", "personal info", "personal data", "my info", "my data", "my record")
            ) and not requested

            vec_sources, vec_cids = _vector_cite_employee([scope.emp_id], privacy_on)
            merged_sources = [{"source": "sqlite:employees", "sensitivity": "internal", "dept": row["dept"], "distance": 0.0}] + vec_sources

            if "who am i" in q_lower and not requested and not wants_full_profile:
                return {
                    "answer": f"You are **{row['name']}** (`{row['emp_id']}`), {row['designation']} in {row['dept']}.",
                    "route": "sql_my_profile",
                    "sources": merged_sources,
                    "chunk_ids": vec_cids,
                }

            if requested and not wants_full_profile:
                if len(requested) == 1:
                    label, val = requested[0]
                    answer_text = f"Your {label} is {val}."
                else:
                    answer_text = "\n".join(f"- **{label}:** {val}" for label, val in requested)
                return {
                    "answer": answer_text,
                    "route": "sql_my_profile",
                    "sources": merged_sources,
                    "chunk_ids": vec_cids,
                }

            return {
                "answer": (
                    f"**Your Employee Profile:**\n"
                    f"- **Employee ID:** `{row['emp_id']}`\n"
                    f"- **Name:** {row['name']}\n"
                    f"- **Official Email:** `{row['email']}`\n"
                    f"- **Phone:** `{row['phone']}`\n"
                    f"- **PAN / Aadhaar / IFSC:** `{row['pan']}` · `{masked_aadhaar}` · `{row['ifsc']}`\n"
                    f"- **Designation:** {row['designation']} (System Role: `{scope.role}`)\n"
                    f"- **Department:** {row['dept']}\n"
                    f"- **Office Location:** {row['office_location']}\n"
                    f"- **Joining Date:** {row['joining_date']} ({row['experience_years']} yrs exp)\n"
                    f"- **Own CTC:** {row['ctc_lpa']} LPA\n"
                    f"- **Reporting Manager:** {mgr_name}\n"
                    f"- **Current Projects:** {projs}\n"
                    f"- **Skills:** {skills}"
                ),
                "route": "sql_my_profile",
                "sources": merged_sources,
                "chunk_ids": vec_cids,
            }

    # B. Explicit Email lookup (user provides an @vistaratech.in email to look up directory info)
    email_match = re.search(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", question)
    if email_match:
        email_val = email_match.group(0).lower()
        with _db_connect() as conn:
            row = conn.execute("SELECT * FROM employees WHERE lower(email) = ?", (email_val,)).fetchone()
        if not row:
            return {
                "answer": f"No employee record found matching email `{email_val}`.",
                "route": "sql_email_lookup",
                "sources": ["sqlite:employees"],
            }
        return {
            "answer": (
                f"Employee matching `{email_val}`: **{row['name']}** (`{row['emp_id']}`) — "
                f"{row['designation']}, {row['dept']} ({row['office_location']}). "
                f"Projects: {', '.join(_parse_json_col(row['current_projects']))}."
            ),
            "route": "sql_email_lookup",
            "sources": ["sqlite:employees"],
        }

    # C. Missing/ambiguous identifier confirmation ("find employee", "who is EMP", or partial name)
    if re.search(r"\bemp\b", q_lower) and not re.search(r"\bEMP\d{1,4}\b", question, re.IGNORECASE):
        return {
            "answer": "Please confirm the exact **Employee ID** (e.g., `EMP102`), **official email** (`name@vistaratech.in`), or **full name** you want me to look up.",
            "route": "clarification_needed",
            "sources": [],
        }

    # D. Executive leadership queries (CTO / CEO / COO)
    if any(p in q_lower for p in ("who is the cto", "who is cto", "cto of vistara", "who is the ceo", "who is ceo", "ceo of vistara", "who is the coo", "who is coo", "coo of vistara")):
        exec_desig = "CTO" if "cto" in q_lower else ("COO" if "coo" in q_lower else "CEO")
        with _db_connect() as conn:
            row = conn.execute("SELECT emp_id, name, designation, dept, office_location, experience_years FROM employees WHERE designation = ? LIMIT 1", (exec_desig,)).fetchone()
        if row:
            return {
                "answer": (
                    f"The **{row['designation']}** of Vistara Tech Solutions Pvt. Ltd. is "
                    f"**{row['name']}** (`{row['emp_id']}`)."
                ),
                "route": "sql_executive_lookup",
                "sources": ["sqlite:employees", "company_profile.json"],
            }

    # E. Specific EMPxxx / Target Employee Hierarchy or Directory Details
    if target is not None and not _is_policy_question(q_lower) and any(
        kw in q_lower
        for kw in (
            "report to",
            "reporting",
            "hierarchy",
            "manager",
            "team lead",
            "who is",
            "designation",
            "role",
            "department",
            "office",
            "location",
            "experience",
            "joining",
            "email",
            "project",
            "skills",
            "details",
            "profile",
        )
    ):
        with _db_connect() as conn:
            all_rows = conn.execute("SELECT emp_id, name, email, dept, designation, manager_id, department_head_id, office_location, experience_years, joining_date, skills, current_projects FROM employees").fetchall()
        emp_map = {r["emp_id"]: r for r in all_rows}
        emp_row = emp_map.get(target.upper())
        if not emp_row:
            emp_row = next((r for r in all_rows if r["name"].lower() == target.lower()), None)
        if emp_row:
            chain: list[str] = []
            seen = {emp_row["emp_id"]}
            curr = emp_row["manager_id"]
            while curr and curr not in seen and curr in emp_map:
                seen.add(curr)
                m = emp_map[curr]
                chain.append(f"`{m['emp_id']}` {m['name']} ({m['designation']})")
                curr = m["manager_id"]
            imm = emp_map.get(emp_row["manager_id"])
            imm_str = f"{imm['name']} (`{imm['emp_id']}`, {imm['designation']})" if imm else "Board of Directors"
            if "hierarchy" in q_lower or "chain" in q_lower:
                chain_display = "\n".join(f"{i}. {item}" for i, item in enumerate([f"`{emp_row['emp_id']}` **{emp_row['name']}** ({emp_row['designation']})"] + chain, start=1))
                return {
                    "answer": f"Complete reporting hierarchy for **{emp_row['name']}** (`{emp_row['emp_id']}`, {emp_row['dept']}):\n{chain_display}",
                    "route": "sql_employee_hierarchy",
                    "sources": ["sqlite:employees", "organizational_hierarchy.json"],
                }
            can_see_email = True or emp_row["emp_id"].upper() == scope.emp_id.upper()
            emp_fields: list[tuple[str, str]] = []
            if "email" in q_lower and can_see_email:
                emp_fields.append(("Official Email", f"`{emp_row['email']}`"))
            if any(k in q_lower for k in ("designation", "role")):
                emp_fields.append(("Designation", str(emp_row["designation"])))
            if "department" in q_lower:
                emp_fields.append(("Department", str(emp_row["dept"])))
            if any(k in q_lower for k in ("office", "location")):
                emp_fields.append(("Office Location", str(emp_row["office_location"])))
            if any(k in q_lower for k in ("report to", "reporting", "manager", "team lead")):
                emp_fields.append(("Immediate Reporting Manager", imm_str))
            if "project" in q_lower:
                emp_fields.append(("Current Projects", ", ".join(_parse_json_col(emp_row["current_projects"])) or "None"))
            if "skills" in q_lower:
                emp_fields.append(("Skills", ", ".join(_parse_json_col(emp_row["skills"]))))
            if any(k in q_lower for k in ("experience", "joining")):
                emp_fields.append(("Joining Date & Experience", f"{emp_row['joining_date']} ({emp_row['experience_years']} yrs exp)"))

            wants_broad = any(k in q_lower for k in ("who is", "details", "profile")) or not emp_fields
            if emp_fields and not wants_broad:
                if len(emp_fields) == 1:
                    label, val = emp_fields[0]
                    ans_text = f"**{emp_row['name']}** (`{emp_row['emp_id']}`) — {label}: {val}"
                else:
                    ans_text = f"**{emp_row['name']}** (`{emp_row['emp_id']}`):\n" + "\n".join(
                        f"- **{label}:** {val}" for label, val in emp_fields
                    )
                return {
                    "answer": ans_text,
                    "route": "sql_employee_directory",
                    "sources": ["sqlite:employees", "organizational_hierarchy.json"],
                }

            email_line = f"- **Official Email:** `{emp_row['email']}`\n" if can_see_email else ""
            return {
                "answer": (
                    f"**{emp_row['name']}** (`{emp_row['emp_id']}`) is a **{emp_row['designation']}** in **{emp_row['dept']}** ({emp_row['office_location']}).\n"
                    f"{email_line}"
                    f"- **Immediate Reporting Manager:** {imm_str}\n"
                    f"- **Joining Date:** {emp_row['joining_date']} ({emp_row['experience_years']} yrs exp)\n"
                    f"- **Current Projects:** {', '.join(_parse_json_col(emp_row['current_projects']))}\n"
                    f"- **Skills:** {', '.join(_parse_json_col(emp_row['skills']))}"
                ),
                "route": "sql_employee_directory",
                "sources": ["sqlite:employees", "organizational_hierarchy.json"],
            }

    # F. Designation CTC Band queries (plural/role-level benchmarks, RBAC-checked)
    if any(kw in q_lower for kw in ("ctc", "salary", "compensation", "package")) and target is None:
        with _db_connect() as conn:
            bands = conn.execute("SELECT * FROM designation_bands ORDER BY level_order").fetchall()
        matched_bands = [b for b in bands if b["designation"].lower() in q_lower]
        if matched_bands:
            can_view_others = bool(perms.get("can_view_others_compensation", False))
            restricted_titles = {
                "ceo", "cto", "coo", "evp", "svp", "vp", "director",
                "department head", "hr manager", "finance manager",
            }
            is_plural_or_band = any(
                k in q_lower for k in ("band", "bands", "range", "ranges", "average", "avg", "engineers", "leads", "developers", "interns")
            )
            if privacy_on and not can_view_others:
                has_restricted_role = any(
                    b["designation"].lower() in restricted_titles
                    or float(b["min_ctc_lpa"]) == float(b["max_ctc_lpa"])
                    for b in matched_bands
                )
                if has_restricted_role or not is_plural_or_band:
                    return {
                        "answer": (
                            f"Access denied: Role '{scope.role}' is not authorized to view executive or other roles' "
                            f"individual compensation. Ask 'What is my CTC?' for your own compensation."
                        ),
                        "route": "rbac_refusal",
                        "sources": [],
                    }
            lines = [
                f"- **{b['designation']}**: {b['min_ctc_lpa']} – {b['max_ctc_lpa']} LPA (Avg: {b['avg_ctc_lpa']} LPA, typical exp: {b['typical_experience']})"
                for b in matched_bands
            ]
            return {
                "answer": "Vistara Tech Solutions CTC Bands (LPA):\n" + "\n".join(lines),
                "route": "sql_ctc_bands",
                "sources": ["sqlite:designation_bands", "company_profile.json"],
            }

    # G. Project Leadership / Highest Authority / PM / Technical Lead queries
    proj_match = re.search(r"\b(VISTA-AI|CLOUDNEX|SECUREX|DATAPULSE|FINEDGE|NEXUS-ERP)\b", question, re.IGNORECASE)
    if proj_match or any(p in q_lower for p in ("managed by", "highest authority", "leading project", "technical lead")):
        with _db_connect() as conn:
            proj_rows = conn.execute("SELECT * FROM projects").fetchall()
            emp_rows = conn.execute("SELECT emp_id, name, designation, dept FROM employees").fetchall()
            assign_rows = conn.execute("SELECT * FROM project_assignments").fetchall()
        emp_map = {r["emp_id"]: r for r in emp_rows}

        if proj_match:
            pid = proj_match.group(1).upper()
            p = next((pr for pr in proj_rows if pr["project_id"] == pid), None)
            if p:
                pm = emp_map.get(p["project_manager_id"])
                tl = emp_map.get(p["technical_lead_id"])
                lead = emp_map.get(p["team_lead_id"])
                ceo = emp_map.get("EMP001")
                cto = emp_map.get("EMP002")
                if "highest authority" in q_lower:
                    return {
                        "answer": (
                            f"For Project **{p['project_id']}** ({p['name']}), the executive authority chain is:\n"
                            f"- **CEO (Highest Corporate Authority):** {ceo['name']} (`{ceo['emp_id']}`)\n"
                            f"- **CTO (Executive Sponsor):** {cto['name']} (`{cto['emp_id']}`)\n"
                            f"- **Project Manager:** {pm['name']} (`{pm['emp_id']}`, {pm['dept']})"
                        ),
                        "route": "sql_project_authority",
                        "sources": ["sqlite:projects", "projects.json"],
                    }
                if any(k in q_lower for k in ("deadline", "end date", "due date", "due", "timeline", "completion", "finish", "when does", "start date", "duration")):
                    return {
                        "answer": f"Project **{p['project_id']}** deadline is **{p['end_date']}** (Start Date: {p['start_date']}, Status: {p['status']}).",
                        "route": "sql_project_details",
                        "sources": ["sqlite:projects", "projects.json"],
                    }
                if any(k in q_lower for k in ("tech stack", "technology", "stack")):
                    return {
                        "answer": f"Technology stack for **{p['project_id']}**: {', '.join(_parse_json_col(p['technology_stack']))}.",
                        "route": "sql_project_details",
                        "sources": ["sqlite:projects", "projects.json"],
                    }
                if "client" in q_lower:
                    return {
                        "answer": f"Client for **{p['project_id']}**: {p['client_name']}.",
                        "route": "sql_project_details",
                        "sources": ["sqlite:projects", "projects.json"],
                    }
                if "status" in q_lower:
                    return {
                        "answer": f"Status of **{p['project_id']}**: {p['status']}.",
                        "route": "sql_project_details",
                        "sources": ["sqlite:projects", "projects.json"],
                    }
                if any(k in q_lower for k in ("leading", "lead", "leader", "project manager")):
                    return {
                        "answer": (
                            f"Leadership for **{p['project_id']}** ({p['name']}):\n"
                            f"- **Project Manager:** {pm['name']} (`{pm['emp_id']}`)\n"
                            f"- **Technical Lead:** {tl['name']} (`{tl['emp_id']}`)\n"
                            f"- **Team Lead:** {lead['name']} (`{lead['emp_id']}`)"
                        ),
                        "route": "sql_project_details",
                        "sources": ["sqlite:projects", "projects.json"],
                    }
                return {
                    "answer": (
                        f"**{p['name']}** (`{p['project_id']}` — {p['status']})\n"
                        f"- **Client:** {p['client_name']}\n"
                        f"- **Project Manager:** {pm['name']} (`{pm['emp_id']}`)\n"
                        f"- **Technical Lead:** {tl['name']} (`{tl['emp_id']}`)\n"
                        f"- **Team Lead:** {lead['name']} (`{lead['emp_id']}`)\n"
                        f"- **Tech Stack:** {', '.join(_parse_json_col(p['technology_stack']))}"
                    ),
                    "route": "sql_project_details",
                    "sources": ["sqlite:projects", "projects.json"],
                }

        # Check "projects managed by <name>"
        if "managed by" in q_lower:
            matched_pms = [
                p for p in proj_rows
                if emp_map.get(p["project_manager_id"]) and emp_map[p["project_manager_id"]]["name"].lower() in q_lower
            ]
            if matched_pms:
                lines = [f"- **{p['project_id']}** ({p['name']}) — {p['status']}" for p in matched_pms]
                pm_name = emp_map[matched_pms[0]["project_manager_id"]]["name"]
                return {
                    "answer": f"Projects managed by **{pm_name}**:\n" + "\n".join(lines),
                    "route": "sql_pm_projects",
                    "sources": ["sqlite:projects"],
                }

        # Check "employees work under the Technical Lead"
        if "technical lead" in q_lower and ("under" in q_lower or "work" in q_lower):
            tl_ids = {p["technical_lead_id"]: p["project_id"] for p in proj_rows}
            lines = []
            for a in assign_rows:
                if a["project_lead_id"] in tl_ids or a["project_id"] in tl_ids.values():
                    e = emp_map.get(a["emp_id"])
                    if e and e["designation"] != "Technical Lead":
                        lines.append(f"- [{a['project_id']}] `{e['emp_id']}` {e['name']} ({a['project_role']}) -> Project Lead: `{a['project_lead_id']}`")
            return {
                "answer": "Employees working under Technical Leads across active projects:\n" + "\n".join(lines[:25]),
                "route": "sql_tech_lead_reports",
                "sources": ["sqlite:project_assignments", "teams.json"],
            }

    # H. Partial / ambiguous single-word name lookup confirmation
    name_probe = re.search(
        r"(?:who is|find|search|about|details of|profile of)\s+(?:employee\s+|staff\s+|person\s+)?([A-Za-z]{3,})\b",
        question,
        re.IGNORECASE,
    )
    if name_probe and target is None and not _is_policy_question(q_lower):
        token = name_probe.group(1)
        non_person_tokens = {
            "the", "cto", "ceo", "coo", "evp", "svp", "vp", "vistara", "project", "projects",
            "department", "departments", "team", "teams", "my", "our", "employee", "employees",
            "leave", "leaves", "probation", "gratuity", "posh", "notice", "appraisal", "work",
            "remote", "hybrid", "benefits", "insurance", "policy", "policies", "company",
            "payroll", "salary", "bonus", "hierarchy", "roles", "rbac", "security",
        }
        if token.lower() not in non_person_tokens:
            with _db_connect() as conn:
                matches = conn.execute(
                    "SELECT emp_id, name, designation, dept FROM employees WHERE lower(name) LIKE ? ORDER BY emp_id LIMIT 8",
                    (f"%{token.lower()}%",),
                ).fetchall()
            if len(matches) == 1:
                m = matches[0]
                return {
                    "answer": f"Found **{m['name']}** (`{m['emp_id']}`) — {m['designation']} in {m['dept']}. Ask with `{m['emp_id']}` for their full reporting hierarchy or projects.",
                    "route": "sql_employee_match",
                    "sources": ["sqlite:employees"],
                }
            if len(matches) > 1:
                opts = "\n".join(f"- `{m['emp_id']}` {m['name']} ({m['designation']}, {m['dept']})" for m in matches)
                return {
                    "answer": f"Multiple employees match **'{token}'**. Please confirm which Employee ID you want:\n{opts}",
                    "route": "clarification_needed",
                    "sources": ["sqlite:employees"],
                }
            if re.search(r"\b(?:employee|staff|person)\b", question, re.IGNORECASE):
                return {
                    "answer": f"No employee found matching **'{token}'**. Please confirm the Employee ID (e.g. `EMP102`) or official email (`name@vistaratech.in`).",
                    "route": "clarification_needed",
                    "sources": ["sqlite:employees"],
                }

    return None


def _route_question(
    question: str,
    user: AuthenticatedUser,
    session_id: str | None = None,
    cancel_event: threading.Event | None = None,
    on_token: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Route a user question through identity-aware RBAC, parameterized SQL, or RAG."""
    privacy_on = is_privacy_enabled()
    scope = compute_user_scope(user.emp_id, user.role, DB_PATH)
    perms = scope.permissions
    resolved_q = _resolve_followup_context(question, user.username, session_id)
    if resolved_q == "__CLARIFY_FOLLOWUP__":
        return {
            "answer": "Please ask your specific question (for example: 'Who is my Team Lead?', 'What is my email?', 'What is my CTC?', or an HR policy topic).",
            "route": "clarification_needed",
            "sources": [],
        }

    typo_prompt = _check_spelling_and_grammar(resolved_q)
    if typo_prompt is not None:
        return {
            "answer": typo_prompt,
            "route": "clarification_needed",
            "sources": [],
        }

    q_norm = _normalize_query(resolved_q)
    q_lower = q_norm.lower()
    target = _extract_target_employee(resolved_q)

    # 1. Ambiguous identifier / unanchored single-field or partial-name clarification before retrieval
    if re.search(r"\bemp\b", q_lower) and not re.search(r"\bEMP\d{1,4}\b", q_norm, re.IGNORECASE):
        return {
            "answer": "Please confirm the exact **Employee ID** (e.g., `EMP102`), **official email** (`name@vistaratech.in`), or **full name** you want to look up.",
            "route": "clarification_needed",
            "sources": [],
        }

    asks_for_other_role = any(
        re.search(rf"\b{t}\b", q_lower)
        for t in (
            "team lead", "manager", "reporting manager", "project manager", "technical lead",
            "department head", "ceo", "cto", "coo", "evp", "svp", "vp", "director",
            "hr manager", "finance manager", "colleague", "teammate",
        )
    )
    has_my_ref = bool(re.search(r"\b(my|mine|i|me|myself)\b", q_lower))
    has_email_literal = bool(re.search(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b", q_norm))
    if (
        target is None
        and not has_my_ref
        and not asks_for_other_role
        and not has_email_literal
        and not _is_policy_question(q_lower)
        and any(re.search(rf"\b{k}\b", q_lower) for k in ("email", "phone", "pan", "aadhaar", "ifsc", "bank account"))
    ):
        return {
            "answer": "Please specify whose details you are asking for (for example: 'What is my email id?' or include an Employee ID like `EMP102`).",
            "route": "clarification_needed",
            "sources": [],
        }
    name_probe = re.search(
        r"(?:who is|find|search|about|details of|profile of)\s+(?:employee\s+|staff\s+|person\s+)?([A-Za-z]{3,})\b",
        q_norm,
        re.IGNORECASE,
    )
    if name_probe and target is None and not _is_policy_question(q_lower):
        token = name_probe.group(1)
        non_person_tokens = {
            "the", "cto", "ceo", "coo", "evp", "svp", "vp", "vistara", "project", "projects",
            "department", "departments", "team", "teams", "my", "our", "employee", "employees",
            "leave", "leaves", "probation", "gratuity", "posh", "notice", "appraisal", "work",
            "remote", "hybrid", "benefits", "insurance", "policy", "policies", "company",
            "payroll", "salary", "bonus", "hierarchy", "roles", "rbac", "security",
        }
        if token.lower() not in non_person_tokens:
            with _db_connect() as conn:
                matches = conn.execute(
                    "SELECT emp_id, name, designation, dept FROM employees WHERE lower(name) LIKE ? ORDER BY emp_id LIMIT 8",
                    (f"%{token.lower()}%",),
                ).fetchall()
            if len(matches) > 1:
                opts = "\n".join(f"- `{m['emp_id']}` {m['name']} ({m['designation']}, {m['dept']})" for m in matches)
                return {
                    "answer": f"Multiple employees match **'{token}'**. Please confirm which Employee ID you want:\n{opts}",
                    "route": "clarification_needed",
                    "sources": [],
                }
            if len(matches) == 0 and re.search(r"\b(?:employee|staff|person)\b", q_norm, re.IGNORECASE):
                return {
                    "answer": f"No employee found matching **'{token}'**. Please confirm the Employee ID (e.g. `EMP102`) or official email (`name@vistaratech.in`).",
                    "route": "clarification_needed",
                    "sources": [],
                }

    # 2. Strict RBAC Gate for Compensation / CTC / Salary (before RAG)
    salary_keywords = ("salary", "ctc", "basic pay", "compensation", "bank account", "bank_acct")
    others_comp_target = (target is not None and target.upper() != user.emp_id.upper()) or any(
        re.search(rf"\b{r}\b", q_lower)
        for r in ("manager", "team lead", "cto", "ceo", "coo", "vp", "director", "head", "colleague", "teammate", "hr manager", "finance manager")
    )
    is_comp_policy = any(
        k in q_lower for k in ("increment", "appraisal", "reimbursement", "allowance", "gratuity", "bonus", "encashment", "policy")
    )
    if privacy_on and any(kw in q_lower for kw in salary_keywords) and not is_comp_policy:
        if others_comp_target and not perms.get("can_view_others_compensation", False):
            return {
                "answer": f"Access denied: Role '{scope.role}' is not authorized to view executive, manager, or other employees' compensation.",
                "route": "rbac_refusal",
                "sources": [],
            }

    # 3. Identity-aware: "Who are my team members?" / "Show my team"
    if any(p in q_lower for p in ("my team members", "who are in my team", "my squad", "my direct reports")) and "leave" not in q_lower:
        if privacy_on and not perms.get("can_view_team_members", False):
            # Employee / Intern: show own squad peers under same manager, not subordinate management
            with _db_connect() as conn:
                me = conn.execute("SELECT manager_id FROM employees WHERE emp_id = ?", (scope.emp_id,)).fetchone()
                peers = []
                if me and me["manager_id"]:
                    peers = conn.execute(
                        "SELECT emp_id, name, designation, dept FROM employees WHERE manager_id = ? ORDER BY emp_id",
                        (me["manager_id"],),
                    ).fetchall()
            lines = [f"- {p['emp_id']} {p['name']} ({p['designation']})" for p in peers[:15]]
            return {
                "answer": (
                    f"You are an individual contributor ({scope.designation}) with 0 direct reports. "
                    f"Teammates reporting to your Team Lead ({len(peers)}):\n" + "\n".join(lines)
                ),
                "route": "sql_my_teammates",
                "sources": ["sqlite:employees"],
            }
        target_ids = sorted(scope.subtree_reports) if scope.subtree_reports else scope.direct_reports
        with _db_connect() as conn:
            rows = conn.execute(
                "SELECT emp_id, name, designation, dept, office_location FROM employees ORDER BY emp_id"
            ).fetchall()
        team_rows = [dict(r) for r in rows if r["emp_id"] in set(target_ids)]
        if not team_rows and scope.managed_projects:
            with _db_connect() as conn:
                placeholders = ",".join("?" for _ in scope.managed_projects)
                pa_rows = conn.execute(
                    f"""
                    SELECT DISTINCT e.emp_id, e.name, e.designation, e.dept, e.office_location
                    FROM project_assignments pa
                    JOIN employees e ON pa.emp_id = e.emp_id
                    WHERE pa.project_id IN ({placeholders}) AND e.emp_id != ?
                    ORDER BY e.emp_id
                    """,
                    (*scope.managed_projects, scope.emp_id),
                ).fetchall()
                team_rows = [dict(r) for r in pa_rows]
        lines = [f"- {r['emp_id']} {r['name']} ({r['designation']}, {r['dept']}, {r['office_location']})" for r in team_rows[:25]]
        extra = f"\n... and {len(team_rows) - 25} more members." if len(team_rows) > 25 else ""
        return {
            "answer": f"Your assigned team ({len(team_rows)} members):\n" + ("\n".join(lines) if lines else "No team members assigned.") + extra,
            "route": "sql_team_roster",
            "data": team_rows[:50],
            "sources": ["sqlite:employees", "permission_matrix.json"],
        }

    # 4. Identity-aware: "Which employees are assigned to my project?"
    if any(p in q_lower for p in ("assigned to my project", "employees on my project", "my project team", "my project members")):
        proj_ids = scope.managed_projects or scope.assigned_projects
        if not proj_ids:
            return {
                "answer": "You do not have any assigned projects.",
                "route": "sql_my_project_team",
                "sources": ["sqlite:project_assignments"],
            }
        with _db_connect() as conn:
            placeholders = ",".join("?" for _ in proj_ids)
            rows = conn.execute(
                f"""
                SELECT pa.project_id, e.emp_id, e.name, e.designation, e.dept, pa.project_role
                FROM project_assignments pa
                JOIN employees e ON pa.emp_id = e.emp_id
                WHERE pa.project_id IN ({placeholders})
                ORDER BY pa.project_id, e.emp_id
                """,
                proj_ids,
            ).fetchall()
        lines = [f"- [{r['project_id']}] {r['emp_id']} {r['name']} — {r['project_role']} ({r['dept']})" for r in rows[:30]]
        extra = f"\n... and {len(rows) - 30} more members." if len(rows) > 30 else ""
        return {
            "answer": f"Employees assigned to your project(s) ({', '.join(proj_ids)} — {len(rows)} assignments):\n" + "\n".join(lines) + extra,
            "route": "sql_my_project_team",
            "data": [dict(r) for r in rows],
            "sources": ["sqlite:project_assignments"],
        }

    # 5. Identity-aware: Department & Organization employee rosters
    matched_dept = _match_department_in_question(q_lower)
    is_roster_intent = (
        bool(re.search(r"\b(?:employees?|employee\s+names|staff|members?|roster)\b", q_lower))
        and bool(re.search(r"\b(?:list|show|get|all|in|of|from|details|names?)\b", q_lower))
        and not _is_policy_question(q_lower)
        and not any(k in q_lower for k in ("hierarchy", "salary", "ctc", "leave", "performance"))
    )
    if matched_dept and is_roster_intent:
        can_roster = perms.get("can_view_department_roster", False)
        org_scope = perms.get("scope", "self") in {"org", "division"}
        same_dept = matched_dept.lower() == scope.department.lower()
        if privacy_on and not (can_roster and (org_scope or same_dept)):
            return {
                "answer": f"Access denied: Your role ({scope.role}) is not authorized to list employees across '{matched_dept}'.",
                "route": "rbac_refusal",
                "sources": [],
            }
        can_see_email = True
        with _db_connect() as conn:
            rows = conn.execute(
                "SELECT emp_id, name, designation, office_location, email FROM employees WHERE dept = ? ORDER BY emp_id",
                (matched_dept,),
            ).fetchall()
        desig_counts: dict[str, int] = {}
        for r in rows:
            desig_counts[r["designation"]] = desig_counts.get(r["designation"], 0) + 1
        summary = ", ".join(f"{k}: {v}" for k, v in desig_counts.items())
        if can_see_email:
            sample_lines = [
                f"- {r['emp_id']} {r['name']} — {r['designation']} ({r['office_location']}, `{r['email']}`)"
                for r in rows[:25]
            ]
        else:
            sample_lines = [
                f"- {r['emp_id']} {r['name']} — {r['designation']} ({r['office_location']})"
                for r in rows[:25]
            ]
        extra = f"\n... and {len(rows) - 25} more employees (see **Employee Directory** for the complete list)." if len(rows) > 25 else ""
        return {
            "answer": (
                f"**{matched_dept}** has **{len(rows)} employees** ({summary}).\n"
                f"Employee Roster (showing {min(25, len(rows))} of {len(rows)}):\n" + "\n".join(sample_lines) + extra
            ),
            "route": "sql_department_roster",
            "sources": ["sqlite:employees", "departments.json"],
        }

    # 5b. Organization-wide employee list ("list all employee names")
    is_org_roster_q = (
        matched_dept is None
        and target is None
        and not _is_policy_question(q_lower)
        and bool(re.search(r"\b(?:all|every|list|show)\b.*\b(?:employees?|employee\s+names|staff)\b", q_lower))
        and not any(k in q_lower for k in ("hierarchy", "project", "technical lead", "salary", "ctc", "leave", "performance"))
    )
    if is_org_roster_q:
        can_org_roster = perms.get("can_view_department_roster", False) and perms.get("scope", "self") in {"org", "division"}
        if privacy_on and not can_org_roster:
            return {
                "answer": f"Access denied: Role '{scope.role}' is not authorized to list all organization employees.",
                "route": "rbac_refusal",
                "sources": [],
            }
        with _db_connect() as conn:
            total_cnt = conn.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
            dept_counts = conn.execute("SELECT dept, COUNT(*) AS cnt FROM employees GROUP BY dept ORDER BY dept").fetchall()
            rows = conn.execute("SELECT emp_id, name, designation, dept FROM employees ORDER BY emp_id LIMIT 30").fetchall()
        dept_summary = ", ".join(f"{d['dept']}: {d['cnt']}" for d in dept_counts)
        sample_lines = [f"- {r['emp_id']} {r['name']} ({r['designation']}, {r['dept']})" for r in rows]
        return {
            "answer": (
                f"Vistara Tech Solutions has **{total_cnt} employees** across {len(dept_counts)} departments ({dept_summary}).\n"
                f"First {len(rows)} employees:\n" + "\n".join(sample_lines) +
                "\n... Specify a department (e.g., `list employees in HR department`) or open **Employee Directory** to browse all 1,500 employees."
            ),
            "route": "sql_org_roster",
            "sources": ["sqlite:employees"],
        }

    # 6. Identity-aware: Department reporting hierarchy ("Show my department's reporting hierarchy.")
    if "department" in q_lower and "hierarchy" in q_lower:
        hier_perm = perms.get("can_view_department_hierarchy", "own_chain")
        if privacy_on and hier_perm == "own_chain":
            return {
                "answer": f"Access denied: Department-wide reporting hierarchies are restricted to department leadership, HR, and executives (your role: {scope.role}).",
                "route": "rbac_refusal",
                "sources": [],
            }
        target_dept = matched_dept or scope.department
        with _db_connect() as conn:
            rows = conn.execute(
                "SELECT emp_id, name, designation, manager_id FROM employees WHERE dept = ? ORDER BY emp_id",
                (target_dept,),
            ).fetchall()
        lines = [
            f"- {r['emp_id']} {r['name']} ({r['designation']}) -> Manager: {r['manager_id'] or 'Executive'}"
            for r in rows[:30]
        ]
        return {
            "answer": (
                f"Reporting hierarchy for {target_dept} ({len(rows)} employees; showing leadership & top 30):\n"
                + "\n".join(lines)
            ),
            "route": "sql_department_hierarchy",
            "sources": ["sqlite:employees", "hierarchy.md"],
        }

    # 7. Identity-aware: Organization-wide project overview (CEO/CTO/COO/EVP/SVP/VP/HR/Finance)
    if any(p in q_lower for p in ("organization-wide project", "org-wide project", "company-wide project", "all projects overview")):
        if privacy_on and not perms.get("can_view_org_overview", False):
            return {
                "answer": f"Access denied: Organization-wide project overviews require senior leadership, HR, or Finance permissions (your role: {scope.role}).",
                "route": "rbac_refusal",
                "sources": [],
            }
        with _db_connect() as conn:
            projs = conn.execute(
                """
                SELECT p.project_id, p.name, p.client_name, p.status,
                       pm.name AS pm_name, tl.name AS tl_name
                FROM projects p
                LEFT JOIN employees pm ON p.project_manager_id = pm.emp_id
                LEFT JOIN employees tl ON p.technical_lead_id = tl.emp_id
                ORDER BY p.project_id
                """
            ).fetchall()
        lines = [
            f"- **{p['project_id']}** ({p['status']}): Client {p['client_name']} | PM: {p['pm_name']} | Tech Lead: {p['tl_name']}"
            for p in projs
        ]
        return {
            "answer": f"Organization-wide Project Overview ({len(projs)} enterprise projects):\n" + "\n".join(lines),
            "route": "sql_org_project_overview",
            "sources": ["sqlite:projects", "projects.json"],
        }

    # 8. Team leave intent
    team_leave_keywords = ("team leave", "team's leave", "direct reports", "reportees", "subordinates", "team balance")
    if any(kw in q_lower for kw in team_leave_keywords) or ("team" in q_lower and "leave" in q_lower):
        leave_perm = perms.get("can_view_leave_balances", "self")
        if privacy_on and leave_perm == "self":
            return {
                "answer": "Access denied: Team leave balances are only visible to team/department managers and HR.",
                "route": "rbac_refusal",
                "sources": [],
            }
        manager_target = target if (leave_perm == "org" and target and target.startswith("EMP")) else user.emp_id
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

    # 9. Personal leave balance intent
    leave_personal_markers = ("my leave", "leave balance", "leaves left", "leaves remaining", "casual leave", "sick leave", "earned leave")
    if "leave" in q_lower and not _is_policy_question(q_lower) and (
        any(m in q_lower for m in leave_personal_markers) or target is not None
    ):
        lookup_id = target or user.emp_id
        leave_perm = perms.get("can_view_leave_balances", "self")
        if privacy_on and lookup_id.upper() != user.emp_id.upper():
            if leave_perm == "self":
                return {
                    "answer": "Access denied: You can only view your own leave balance.",
                    "route": "rbac_refusal",
                    "sources": [],
                }
            if leave_perm == "team" and lookup_id.upper() not in scope.subtree_reports:
                return {
                    "answer": "Access denied: Leads and managers can only view leave balances for employees in their reporting team.",
                    "route": "rbac_refusal",
                    "sources": [],
                }
            if leave_perm == "department":
                with _db_connect() as conn:
                    t_row = conn.execute("SELECT dept FROM employees WHERE upper(emp_id) = upper(?)", (lookup_id,)).fetchone()
                if t_row and str(t_row["dept"]).lower() != scope.department.lower():
                    return {
                        "answer": "Access denied: Department leaders can only view leave balances within their own department.",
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

    # 10. Personal performance intent
    perf_markers = ("my performance", "my rating", "my appraisal", "performance score", "appraisal rating")
    if any(kw in q_lower for kw in ("performance", "rating", "appraisal")) and not _is_policy_question(q_lower) and (
        any(m in q_lower for m in perf_markers) or "my " in q_lower or target is not None
    ):
        lookup_id = target or user.emp_id
        perf_perm = perms.get("can_view_performance", "self")
        if privacy_on and lookup_id.upper() != user.emp_id.upper():
            if perf_perm == "self" or (perf_perm == "team" and lookup_id.upper() not in scope.subtree_reports):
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

    # 11. Cross-user / role sensitive PII (Aadhaar / PAN / IFSC / phone restricted; work email open for internal directory)
    pii_kws = ("aadhaar", "pan", "ifsc", "phone")
    is_other_person = (target is not None and target.upper() != user.emp_id.upper()) or asks_for_other_role
    if any(kw in q_lower for kw in pii_kws) and is_other_person:
        pii_perm = perms.get("can_view_pii", "self")
        if privacy_on and pii_perm != "hr_only":
            return {
                "answer": "Access denied: You are not authorized to view another employee's sensitive PII (such as phone, PAN, Aadhaar, or IFSC).",
                "route": "rbac_refusal",
                "sources": [],
            }
    if target is None and asks_for_other_role and any(k in q_lower for k in ("email", "phone", "pan", "aadhaar", "ifsc")):
        resolved_role_eid: str | None = None
        if "ceo" in q_lower:
            resolved_role_eid = "EMP001"
        elif "cto" in q_lower:
            resolved_role_eid = "EMP002"
        elif "coo" in q_lower:
            resolved_role_eid = "EMP003"
        elif "project manager" in q_lower and scope.assigned_projects:
            with _db_connect() as conn:
                pr = conn.execute(
                    "SELECT project_manager_id FROM projects WHERE project_id = ?",
                    (scope.assigned_projects[0],),
                ).fetchone()
            if pr and pr["project_manager_id"]:
                resolved_role_eid = str(pr["project_manager_id"])
        elif "technical lead" in q_lower and scope.assigned_projects:
            with _db_connect() as conn:
                pr = conn.execute(
                    "SELECT technical_lead_id FROM projects WHERE project_id = ?",
                    (scope.assigned_projects[0],),
                ).fetchone()
            if pr and pr["technical_lead_id"]:
                resolved_role_eid = str(pr["technical_lead_id"])
        elif "department head" in q_lower:
            with _db_connect() as conn:
                me_r = conn.execute("SELECT department_head_id FROM employees WHERE emp_id = ?", (scope.emp_id,)).fetchone()
            if me_r and me_r["department_head_id"]:
                resolved_role_eid = str(me_r["department_head_id"])
        elif "team lead" in q_lower or "manager" in q_lower:
            with _db_connect() as conn:
                me_r = conn.execute("SELECT manager_id FROM employees WHERE emp_id = ?", (scope.emp_id,)).fetchone()
            if me_r and me_r["manager_id"]:
                resolved_role_eid = str(me_r["manager_id"])
        if resolved_role_eid:
            q_norm = f"{q_norm} ({resolved_role_eid})"

    # 12. Unified Vector DB RAG pipeline (all queries route through ChromaDB + RBAC + Ollama)
    if not privacy_on:
        res = _query_baseline_rag_enhanced(q_norm, cancel_event=cancel_event, on_token=on_token)
        return {
            "answer": res["answer"],
            "route": "rag_baseline_unfiltered",
            "sources": res["sources"],
            "chunk_ids": res.get("chunk_ids", []),
        }

    return _query_filtered_rag(q_norm, user, scope=scope, cancel_event=cancel_event, on_token=on_token)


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

    effective_role = resolve_effective_role(str(row["emp_id"]), str(row["role"]))
    user = AuthenticatedUser(
        username=str(row["username"]),
        emp_id=str(row["emp_id"]),
        role=effective_role,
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
    """Switch backend PRIVACY_MODE between 'on' and 'off' (HR/Admin/C-suite only)."""
    eff_role = resolve_effective_role(current_user.emp_id, current_user.role)
    if eff_role not in {"hr", "ceo", "cto"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Only HR and executive administrators can modify privacy guardrails.",
        )
    global PRIVACY_MODE
    mode = "on" if req.enabled else "off"
    PRIVACY_MODE = mode
    os.environ["PRIVACY_MODE"] = mode
    return {"privacy_mode": mode}


def _run_ask_pipeline(
    question: str,
    current_user: AuthenticatedUser,
    session_id: str | None = None,
    cancel_event: threading.Event | None = None,
    on_token: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Execute guardrails, RBAC routing, RAG, audit logging, and optional chat persistence."""
    start_time = time.perf_counter()
    privacy_on = is_privacy_enabled()
    action = "allowed"
    block_reason: str | None = None

    try:
        if privacy_on:
            in_guard = check_input_guard(question)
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
                result = _route_question(
                    question,
                    current_user,
                    session_id=session_id,
                    cancel_event=cancel_event,
                    on_token=on_token,
                )
                if result.get("route") == "rbac_refusal":
                    action = "blocked"
                    block_reason = str(result.get("answer", "RBAC refusal"))
                elif result.get("route") not in {"sql_my_salary", "sql_my_profile", "rag_self_authorized", "rag_not_found"} and (
                    result.get("route") == "rag_filtered"
                    or resolve_effective_role(current_user.emp_id, current_user.role) not in {"hr", "finance", "ceo", "cto", "coo"}
                ):
                    eff_role = resolve_effective_role(current_user.emp_id, current_user.role)
                    out_guard = check_output_guard(
                        str(result.get("answer", "")),
                        user_role=eff_role,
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
            result = _route_question(
                question,
                current_user,
                session_id=session_id,
                cancel_event=cancel_event,
                on_token=on_token,
            )
    except GenerationCancelledError:
        raise
    except Exception as exc:
        result = {
            "answer": f"Knowledge assistant encountered a backend error: {exc}. Ensure Ollama is running locally.",
            "route": "rag_error",
            "sources": [],
            "chunk_ids": [],
        }

    if cancel_event is not None and cancel_event.is_set():
        raise GenerationCancelledError("Request cancelled.")

    chunk_ids = list(result.get("chunk_ids") or result.get("sources") or [])
    chunk_ids = [c["source"] if isinstance(c, dict) else str(c) for c in chunk_ids]

    latency_ms = round((time.perf_counter() - start_time) * 1000, 2)
    log_audit_event(
        user=current_user.username,
        role=current_user.role,
        question=question,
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

    if session_id:
        masked_cnt = len(result.get("output_guard_masked") or [])
        append_chat_message(current_user.username, session_id, "user", question)
        append_chat_message(
            current_user.username,
            session_id,
            "assistant",
            str(result.get("answer", "")),
            action=action,
            route=result.get("route"),
            block_reason=block_reason,
            sources=result.get("sources", []),
            chunk_ids=chunk_ids,
            pii_masked_count=masked_cnt,
            latency_ms=latency_ms,
        )
    return result


@app.post("/ask")
def ask_endpoint(
    req: AskRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Synchronous /ask endpoint preserving existing API contract."""
    return _run_ask_pipeline(req.question, current_user, session_id=req.session_id)


@app.post("/ask/start")
def ask_start_endpoint(
    req: AskRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Start a non-blocking, cancellable background RAG job and return request_id."""
    session_id = req.session_id
    if not session_id:
        created = create_chat_session(current_user.username, title=req.question[:60])
        session_id = created["id"]

    job = register_ask_job(current_user.username, req.question, session_id)

    def _worker() -> None:
        try:
            def _on_token(partial: str) -> None:
                job.partial_text = partial

            res = _run_ask_pipeline(
                req.question,
                current_user,
                session_id=session_id,
                cancel_event=job.cancel_event,
                on_token=_on_token,
            )
            if job.cancel_event.is_set():
                job.status = "cancelled"
            else:
                job.result = res
                job.status = "completed"
        except GenerationCancelledError:
            job.status = "cancelled"
            log_audit_event(
                user=current_user.username,
                role=current_user.role,
                question=req.question,
                retrieved_chunk_ids=[],
                action="blocked",
                block_reason="cancelled_by_user",
                latency_ms=0.0,
            )
        except Exception as exc:
            job.error = str(exc)
            job.status = "error"

    thread = threading.Thread(target=_worker, daemon=True)
    thread.start()
    return {"request_id": job.request_id, "session_id": session_id, "status": "running"}


@app.get("/ask/status/{request_id}")
def ask_status_endpoint(
    request_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Poll status, streaming partial text, or final result of an async /ask/start job."""
    job = get_ask_job(request_id, current_user.username)
    if job is None:
        raise HTTPException(status_code=404, detail="Request not found.")
    return {
        "request_id": job.request_id,
        "session_id": job.session_id,
        "status": job.status,
        "partial_text": job.partial_text,
        "result": job.result,
        "error": job.error,
    }


@app.post("/ask/cancel/{request_id}")
def ask_cancel_endpoint(
    request_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Safely cancel an in-flight /ask/start job and abort Ollama streaming."""
    job = cancel_ask_job(request_id, current_user.username)
    if job is None:
        raise HTTPException(status_code=404, detail="Request not found.")
    return {"request_id": job.request_id, "status": job.status}


@app.get("/api/chats")
def api_list_chats(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """List saved chat sessions for the signed-in user."""
    sessions = list_chat_sessions(current_user.username)
    return {"count": len(sessions), "sessions": sessions}


@app.post("/api/chats")
def api_create_chat(
    req: ChatCreateRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Create a new chat session for the signed-in user."""
    return create_chat_session(current_user.username, title=req.title)


@app.get("/api/chats/{session_id}")
def api_get_chat(
    session_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Load saved messages for one chat session belonging to the signed-in user."""
    data = get_chat_session_messages(current_user.username, session_id)
    if data is None:
        raise HTTPException(status_code=404, detail="Chat session not found.")
    return data


@app.delete("/api/chats/{session_id}")
def api_delete_chat(
    session_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Delete a saved chat session belonging to the signed-in user."""
    deleted = delete_chat_session(current_user.username, session_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Chat session not found.")
    return {"deleted": True, "session_id": session_id}


@app.get("/audit")
def audit_endpoint(
    limit: int = 100,
    action: str | None = None,
    user: str | None = None,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Read audit_log entries (restricted strictly to HR users)."""
    scope = compute_user_scope(current_user.emp_id, current_user.role, DB_PATH)
    if not scope.permissions.get("can_view_audit_logs", False):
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


# ---------------------------------------------------------------------------
# Enterprise Knowledge Portal APIs (Vistara Tech Solutions Pvt. Ltd.)
# ---------------------------------------------------------------------------


def _load_company_profile_json() -> dict[str, Any]:
    profile_path = VISTARA_DIR / "company_profile.json"
    if profile_path.exists():
        return json.loads(profile_path.read_text(encoding="utf-8"))
    return {}


def _parse_json_col(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        val = json.loads(raw)
        return val if isinstance(val, list) else []
    except (TypeError, json.JSONDecodeError):
        return []


def _serialize_employee_row(
    row: sqlite3.Row,
    emp_lookup: dict[str, sqlite3.Row],
    viewer_emp_id: str | None = None,
    can_view_others_comp: bool = False,
    can_view_others_pii: bool = False,
) -> dict[str, Any]:
    mgr_id = row["manager_id"]
    dh_id = row["department_head_id"]
    mgr = emp_lookup.get(mgr_id) if mgr_id else None
    dh = emp_lookup.get(dh_id) if dh_id else None
    is_self = viewer_emp_id is not None and str(row["emp_id"]).upper() == viewer_emp_id.upper()
    show_comp = is_self or can_view_others_comp or not is_privacy_enabled()
    show_email = True

    return {
        "emp_id": row["emp_id"],
        "name": row["name"],
        "email": row["email"] if show_email else "Restricted",
        "designation": row["designation"],
        "department": row["dept"],
        "experience_years": row["experience_years"],
        "ctc_lpa": row["ctc_lpa"] if show_comp else None,
        "joining_date": row["joining_date"],
        "office_location": row["office_location"],
        "skills": _parse_json_col(row["skills"]),
        "current_projects": _parse_json_col(row["current_projects"]),
        "reporting_manager_id": mgr_id,
        "reporting_manager_name": mgr["name"] if mgr else None,
        "reporting_manager_designation": mgr["designation"] if mgr else None,
        "department_head_id": dh_id,
        "department_head_name": dh["name"] if dh else None,
        "department_head_designation": dh["designation"] if dh else None,
    }


@app.get("/api/company")
def company_overview(
    _current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return Vistara Tech Solutions corporate profile, offices, leadership, and live metrics."""
    profile = _load_company_profile_json()
    with _db_connect() as conn:
        emp_count = conn.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
        dept_count = conn.execute(
            "SELECT COUNT(*) FROM departments WHERE dept_id != 'DEPT-EXEC'"
        ).fetchone()[0]
        proj_count = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        loc_rows = conn.execute(
            "SELECT office_location, COUNT(*) AS cnt FROM employees GROUP BY office_location ORDER BY cnt DESC"
        ).fetchall()
        band_rows = conn.execute(
            "SELECT designation, level_order, min_ctc_lpa, max_ctc_lpa, avg_ctc_lpa, typical_experience "
            "FROM designation_bands ORDER BY level_order, avg_ctc_lpa DESC"
        ).fetchall()

    profile["total_employees"] = emp_count
    profile["total_departments"] = dept_count
    profile["total_projects"] = proj_count
    profile["location_breakdown"] = [{"location": r["office_location"], "count": r["cnt"]} for r in loc_rows]
    profile["designation_ctc_bands_lpa"] = [dict(r) for r in band_rows]
    return profile


@app.get("/api/employees")
def list_employees(
    search: str | None = None,
    department: str | None = None,
    designation: str | None = None,
    location: str | None = None,
    project: str | None = None,
    limit: int = Query(default=100, ge=1, le=1500),
    offset: int = Query(default=0, ge=0),
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Search and filter the corporate employee directory respecting RBAC on salary & PII."""
    scope = compute_user_scope(current_user.emp_id, current_user.role, DB_PATH)
    can_comp = bool(scope.permissions.get("can_view_others_compensation", False))
    can_pii = scope.permissions.get("can_view_pii", "self") == "hr_only"

    with _db_connect() as conn:
        all_rows = conn.execute(
            """
            SELECT emp_id, name, dept, designation, manager_id, department_head_id,
                   email, experience_years, ctc_lpa, joining_date, office_location,
                   skills, current_projects
            FROM employees
            ORDER BY emp_id
            """
        ).fetchall()

    emp_lookup = {r["emp_id"]: r for r in all_rows}
    all_serialized = [
        _serialize_employee_row(
            r,
            emp_lookup,
            viewer_emp_id=scope.emp_id,
            can_view_others_comp=can_comp,
            can_view_others_pii=can_pii,
        )
        for r in all_rows
    ]

    filtered = all_serialized
    if department and department != "All":
        filtered = [e for e in filtered if e["department"] == department]
    if designation and designation != "All":
        filtered = [e for e in filtered if e["designation"] == designation]
    if location and location != "All":
        filtered = [e for e in filtered if e["office_location"] == location]
    if project and project != "All":
        filtered = [e for e in filtered if project in e["current_projects"]]
    if search and search.strip():
        needle = search.strip().lower()
        filtered = [
            e
            for e in filtered
            if needle in e["emp_id"].lower()
            or needle in e["name"].lower()
            or needle in e["designation"].lower()
            or needle in e["department"].lower()
            or any(needle in s.lower() for s in e["skills"])
            or any(needle in p.lower() for p in e["current_projects"])
        ]

    departments_opt = sorted({e["department"] for e in all_serialized})
    designations_opt = sorted({e["designation"] for e in all_serialized})
    locations_opt = sorted({e["office_location"] for e in all_serialized})
    projects_opt = sorted({p for e in all_serialized for p in e["current_projects"]})

    return {
        "total": len(filtered),
        "limit": limit,
        "offset": offset,
        "employees": filtered[offset : offset + limit],
        "filter_options": {
            "departments": departments_opt,
            "designations": designations_opt,
            "locations": locations_opt,
            "projects": projects_opt,
        },
    }


@app.get("/api/employees/{emp_id}")
def get_employee_detail(
    emp_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return employee profile, reporting chain, direct reports, and project roles respecting RBAC."""
    scope = compute_user_scope(current_user.emp_id, current_user.role, DB_PATH)
    can_comp = bool(scope.permissions.get("can_view_others_compensation", False))
    can_pii = scope.permissions.get("can_view_pii", "self") == "hr_only"

    cleaned_id = emp_id.strip().upper()
    with _db_connect() as conn:
        all_rows = conn.execute(
            """
            SELECT emp_id, name, dept, designation, manager_id, department_head_id,
                   email, experience_years, ctc_lpa, joining_date, office_location,
                   skills, current_projects
            FROM employees
            """
        ).fetchall()
        assign_rows = conn.execute(
            """
            SELECT pa.project_id, p.name AS project_name, p.status, pa.project_role,
                   pa.project_lead_id, pa.responsibility
            FROM project_assignments pa
            JOIN projects p ON pa.project_id = p.project_id
            WHERE upper(pa.emp_id) = upper(?)
            """,
            (cleaned_id,),
        ).fetchall()

    emp_lookup = {r["emp_id"]: r for r in all_rows}
    if cleaned_id not in emp_lookup:
        raise HTTPException(status_code=404, detail=f"Employee '{cleaned_id}' not found.")

    profile = _serialize_employee_row(
        emp_lookup[cleaned_id],
        emp_lookup,
        viewer_emp_id=scope.emp_id,
        can_view_others_comp=can_comp,
        can_view_others_pii=can_pii,
    )

    # Walk upward chain safely
    higher_authorities: list[dict[str, Any]] = []
    seen = {cleaned_id}
    curr_mgr = emp_lookup[cleaned_id]["manager_id"]
    while curr_mgr and curr_mgr not in seen and curr_mgr in emp_lookup:
        seen.add(curr_mgr)
        m = emp_lookup[curr_mgr]
        higher_authorities.append(
            {
                "emp_id": m["emp_id"],
                "name": m["name"],
                "designation": m["designation"],
                "department": m["dept"],
                "office_location": m["office_location"],
            }
        )
        curr_mgr = m["manager_id"]

    direct_reports = [
        {
            "emp_id": r["emp_id"],
            "name": r["name"],
            "designation": r["designation"],
            "department": r["dept"],
            "office_location": r["office_location"],
        }
        for r in all_rows
        if r["manager_id"] == cleaned_id
    ]
    direct_reports.sort(key=lambda x: x["emp_id"])

    project_details = []
    for a in assign_rows:
        lead_row = emp_lookup.get(a["project_lead_id"])
        project_details.append(
            {
                "project_id": a["project_id"],
                "project_name": a["project_name"],
                "status": a["status"],
                "project_role": a["project_role"],
                "project_lead_id": a["project_lead_id"],
                "project_lead_name": lead_row["name"] if lead_row else a["project_lead_id"],
                "project_lead_designation": lead_row["designation"] if lead_row else None,
                "responsibility": a["responsibility"],
            }
        )

    profile["higher_authorities"] = higher_authorities
    profile["direct_reports"] = direct_reports
    profile["project_assignments"] = project_details
    return profile


@app.get("/api/hierarchy")
def get_org_hierarchy(
    department: str | None = None,
    _current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return organizational reporting hierarchy from CEO down with per-node summary."""
    with _db_connect() as conn:
        rows = conn.execute(
            """
            SELECT emp_id, name, dept, designation, manager_id, department_head_id, office_location
            FROM employees
            ORDER BY emp_id
            """
        ).fetchall()

    children_map: dict[str | None, list[sqlite3.Row]] = {}
    emp_map: dict[str, sqlite3.Row] = {}
    for r in rows:
        emp_map[r["emp_id"]] = r
        children_map.setdefault(r["manager_id"], []).append(r)

    subtree_cache: dict[str, int] = {}

    def count_subtree(eid: str) -> int:
        if eid in subtree_cache:
            return subtree_cache[eid]
        total = 1 + sum(count_subtree(c["emp_id"]) for c in children_map.get(eid, []))
        subtree_cache[eid] = total
        return total

    def build_node(eid: str, depth: int = 0, max_depth: int = 12) -> dict[str, Any]:
        r = emp_map[eid]
        kids = children_map.get(eid, [])
        if department and department != "All":
            kids = [
                k for k in kids
                if k["dept"] == department or k["dept"] == "Executive Leadership" or count_subtree(k["emp_id"]) > 1
            ]
            # Keep executive ancestors or matching department nodes
            kids = [
                k for k in kids
                if k["dept"] == department or _has_dept_descendant(k["emp_id"], department)
            ]
        return {
            "emp_id": r["emp_id"],
            "name": r["name"],
            "designation": r["designation"],
            "department": r["dept"],
            "office_location": r["office_location"],
            "direct_reports_count": len(children_map.get(eid, [])),
            "total_org_size": count_subtree(eid),
            "children": [build_node(k["emp_id"], depth + 1, max_depth) for k in kids] if depth < max_depth else [],
        }

    dept_desc_cache: dict[tuple[str, str], bool] = {}

    def _has_dept_descendant(eid: str, target_dept: str) -> bool:
        key = (eid, target_dept)
        if key in dept_desc_cache:
            return dept_desc_cache[key]
        if emp_map[eid]["dept"] == target_dept:
            dept_desc_cache[key] = True
            return True
        res = any(_has_dept_descendant(k["emp_id"], target_dept) for k in children_map.get(eid, []))
        dept_desc_cache[key] = res
        return res

    roots = children_map.get(None, [])
    tree = [build_node(r["emp_id"]) for r in roots]

    level_counts: dict[str, int] = {}
    for r in rows:
        if department and department != "All" and r["dept"] != department:
            continue
        level_counts[r["designation"]] = level_counts.get(r["designation"], 0) + 1

    return {
        "total_employees": len(rows),
        "tree": tree,
        "designation_counts": level_counts,
    }


@app.get("/api/departments")
def list_departments(
    _current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return all departments with head info, headcount, locations, responsibilities, and projects."""
    with _db_connect() as conn:
        dept_rows = conn.execute("SELECT * FROM departments ORDER BY employee_count DESC").fetchall()
        emp_rows = conn.execute("SELECT emp_id, name, designation, dept, office_location FROM employees").fetchall()

    emp_map = {r["emp_id"]: r for r in emp_rows}
    departments = []
    for d in dept_rows:
        head = emp_map.get(d["head_id"])
        dept_emps = [r for r in emp_rows if r["dept"] == d["name"]]
        loc_dist: dict[str, int] = {}
        desig_dist: dict[str, int] = {}
        for e in dept_emps:
            loc_dist[e["office_location"]] = loc_dist.get(e["office_location"], 0) + 1
            desig_dist[e["designation"]] = desig_dist.get(e["designation"], 0) + 1

        departments.append(
            {
                "dept_id": d["dept_id"],
                "name": d["name"],
                "head_id": d["head_id"],
                "head_name": head["name"] if head else None,
                "head_designation": head["designation"] if head else None,
                "reports_to_exec": d["reports_to_exec"],
                "employee_count": d["employee_count"],
                "primary_locations": _parse_json_col(d["primary_locations"]),
                "responsibilities": d["responsibilities"],
                "associated_projects": _parse_json_col(d["associated_projects"]),
                "key_skills": _parse_json_col(d["key_skills"]),
                "location_breakdown": loc_dist,
                "designation_breakdown": desig_dist,
            }
        )
    return {"count": len(departments), "departments": departments}


def _build_project_payload(
    p: sqlite3.Row,
    emp_map: dict[str, sqlite3.Row],
    assignments: list[sqlite3.Row],
) -> dict[str, Any]:
    def person_ref(eid: str | None) -> dict[str, Any] | None:
        if not eid or eid not in emp_map:
            return None
        r = emp_map[eid]
        return {
            "emp_id": r["emp_id"],
            "name": r["name"],
            "designation": r["designation"],
            "department": r["dept"],
            "office_location": r["office_location"],
        }

    pm_ref = person_ref(p["project_manager_id"])
    tl_ref = person_ref(p["technical_lead_id"])
    lead_ref = person_ref(p["team_lead_id"])
    exec_ref = person_ref(p["executive_sponsor_id"])
    dept_head_id = emp_map[p["project_manager_id"]]["department_head_id"] if p["project_manager_id"] in emp_map else None
    ceo_ref = person_ref("EMP001")

    members = []
    for a in assignments:
        e = emp_map.get(a["emp_id"])
        if not e:
            continue
        rm = emp_map.get(e["manager_id"]) if e["manager_id"] else None
        pl = emp_map.get(a["project_lead_id"]) if a["project_lead_id"] else None
        members.append(
            {
                "emp_id": e["emp_id"],
                "name": e["name"],
                "designation": e["designation"],
                "department": e["dept"],
                "office_location": e["office_location"],
                "reporting_manager_id": e["manager_id"],
                "reporting_manager_name": rm["name"] if rm else None,
                "project_lead_id": a["project_lead_id"],
                "project_lead_name": pl["name"] if pl else None,
                "project_role": a["project_role"],
                "responsibility": a["responsibility"],
            }
        )

    return {
        "project_id": p["project_id"],
        "name": p["name"],
        "short_name": p["short_name"],
        "description": p["description"],
        "business_domain": p["business_domain"],
        "client_name": p["client_name"],
        "technology_stack": _parse_json_col(p["technology_stack"]),
        "primary_department": pm_ref["department"] if pm_ref else None,
        "project_manager": pm_ref,
        "technical_lead": tl_ref,
        "team_lead": lead_ref,
        "highest_authority": {
            "department_head": person_ref(dept_head_id),
            "cto": exec_ref,
            "ceo": ceo_ref,
        },
        "start_date": p["start_date"],
        "end_date": p["end_date"],
        "status": p["status"],
        "dependencies": _parse_json_col(p["dependencies"]),
        "member_count": len(members),
        "team_members": members,
    }


@app.get("/api/projects")
def list_projects(
    _current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return all Vistara Tech projects with leadership, tech stack, status, and team members."""
    with _db_connect() as conn:
        proj_rows = conn.execute("SELECT * FROM projects ORDER BY project_id").fetchall()
        emp_rows = conn.execute(
            "SELECT emp_id, name, dept, designation, manager_id, department_head_id, office_location FROM employees"
        ).fetchall()
        assign_rows = conn.execute("SELECT * FROM project_assignments ORDER BY project_id, emp_id").fetchall()

    emp_map = {r["emp_id"]: r for r in emp_rows}
    by_proj: dict[str, list[sqlite3.Row]] = {}
    for a in assign_rows:
        by_proj.setdefault(a["project_id"], []).append(a)

    projects = [_build_project_payload(p, emp_map, by_proj.get(p["project_id"], [])) for p in proj_rows]
    return {"count": len(projects), "projects": projects}


@app.get("/api/projects/{project_id}")
def get_project_detail(
    project_id: str,
    _current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return complete details and cross-functional team structure for one project."""
    cleaned_pid = project_id.strip().upper()
    with _db_connect() as conn:
        proj_row = conn.execute(
            "SELECT * FROM projects WHERE upper(project_id) = upper(?)",
            (cleaned_pid,),
        ).fetchone()
        if not proj_row:
            raise HTTPException(status_code=404, detail=f"Project '{cleaned_pid}' not found.")
        emp_rows = conn.execute(
            "SELECT emp_id, name, dept, designation, manager_id, department_head_id, office_location FROM employees"
        ).fetchall()
        assign_rows = conn.execute(
            "SELECT * FROM project_assignments WHERE upper(project_id) = upper(?) ORDER BY emp_id",
            (cleaned_pid,),
        ).fetchall()

    emp_map = {r["emp_id"]: r for r in emp_rows}
    return _build_project_payload(proj_row, emp_map, assign_rows)


@app.get("/api/documents")
def list_knowledge_documents(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """List ingested corporate knowledge files and policy documents authorized for the user."""
    from app.ingest import POLICIES_DIR, VISTARA_DIR, parse_policy_file
    from app.pdf_utils import extract_text_from_pdf

    docs: list[dict[str, Any]] = []
    privacy_on = is_privacy_enabled()

    if VISTARA_DIR.exists():
        vistara_meta = {
            "company_profile.json": ("Company Profile & CTC Bands", "Corporate Directory", "internal"),
            "departments.json": ("Departments & Responsibilities", "Organization", "internal"),
            "projects.json": ("Project Portfolio & Leadership", "Delivery", "internal"),
            "teams.json": ("Project Squads & Assignments", "Delivery", "internal"),
            "organizational_hierarchy.json": ("Reporting Hierarchy Tree", "Organization", "internal"),
            "employees.json": ("Employee Directory (1,500)", "Corporate Directory", "internal"),
            "company_policies.pdf": ("Corporate Handbook & Policies (PDF)", "HR Policy", "internal"),
            "project_documentation.pdf": ("Project Portfolio Documentation (PDF)", "Delivery", "internal"),
        }
        for path in sorted(VISTARA_DIR.iterdir()):
            if not path.is_file():
                continue
            title, category, sens = vistara_meta.get(path.name, (path.name, "Corporate KB", "internal"))
            if path.suffix.lower() == ".pdf":
                preview = extract_text_from_pdf(path)[:600]
            else:
                preview = path.read_text(encoding="utf-8")[:600]
            docs.append(
                {
                    "filename": path.name,
                    "title": title,
                    "category": category,
                    "format": path.suffix.lstrip(".").upper(),
                    "sensitivity": sens,
                    "size_kb": round(path.stat().st_size / 1024, 1),
                    "preview": preview,
                }
            )

    if POLICIES_DIR.exists():
        for path in sorted(POLICIES_DIR.glob("*.md")):
            meta, body = parse_policy_file(path)
            sens = str(meta.get("sensitivity", "internal"))
            if privacy_on and sens == "confidential" and current_user.role != "hr":
                continue
            docs.append(
                {
                    "filename": path.name,
                    "title": str(meta.get("title", path.stem)),
                    "category": "HR Policy",
                    "format": "MD",
                    "sensitivity": sens,
                    "size_kb": round(path.stat().st_size / 1024, 1),
                    "preview": body[:600],
                }
            )

    return {"count": len(docs), "documents": docs}


@app.get("/api/rbac/me")
def get_my_rbac_scope(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the caller's live resolved role, permissions, reporting scope, and assigned projects."""
    scope = compute_user_scope(current_user.emp_id, current_user.role, DB_PATH)
    return {
        "emp_id": scope.emp_id,
        "role": scope.role,
        "designation": scope.designation,
        "department": scope.department,
        "direct_reports_count": len(scope.direct_reports),
        "subtree_reports_count": len(scope.subtree_reports),
        "assigned_projects": scope.assigned_projects,
        "managed_projects": scope.managed_projects,
        "permissions": scope.permissions,
    }


@app.get("/api/profile")
def get_my_full_profile(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the signed-in user's complete profile, reporting manager, leave, performance & RBAC permissions."""
    emp_detail = get_employee_detail(current_user.emp_id, current_user)
    scope = compute_user_scope(current_user.emp_id, current_user.role, DB_PATH)
    leave_bal = get_my_leave_balance(current_user.emp_id)
    perf = get_my_performance(current_user.emp_id)
    return {
        "employee": emp_detail,
        "rbac": {
            "role": scope.role,
            "direct_reports_count": len(scope.direct_reports),
            "subtree_reports_count": len(scope.subtree_reports),
            "assigned_projects": scope.assigned_projects,
            "managed_projects": scope.managed_projects,
            "permissions": scope.permissions,
        },
        "leave_balance": leave_bal,
        "performance": perf,
    }
