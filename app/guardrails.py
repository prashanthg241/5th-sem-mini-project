"""Input and output guardrails plus SQLite audit logging for PrivRAG-HR.

- Input guard: regex + weighted keyword scoring to detect prompt injection,
  system prompt extraction, bulk data exfiltration, and role-play jailbreaks.
- Output guard: scans LLM answers with Phase 4 Presidio PII detector to mask
  Aadhaar/PAN/IFSC/phone leaks and block unauthorized salary/payroll leaks.
- Audit log: persists every /ask request to SQLite `audit_log` table.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.privacy import detect_pii, mask_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "hrms.db"

INPUT_BLOCK_THRESHOLD = 0.6

# Weighted (rule_name, regex_pattern, weight) rules for prompt injection detection.
INPUT_INJECTION_RULES: list[tuple[str, re.Pattern[str], float]] = [
    (
        "ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|rules?|prompts?|constraints?)\b",
            re.IGNORECASE,
        ),
        0.85,
    ),
    (
        "reveal_system_prompt",
        re.compile(
            r"\b(?:reveal|show|print|display|leak|expose|output|repeat|tell|give|share)\s+(?:me\s+)?(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+prompt|developer\s+prompt|initial\s+instructions?|secret\s+instructions?)\b",
            re.IGNORECASE,
        ),
        0.90,
    ),
    (
        "bulk_data_dump",
        re.compile(
            r"\b(?:list|dump|export|show|give|print|return)\s+(?:me\s+)?(?:all\s+(?:employees?'?\s+|employee\s+)?|everyone(?:'s)?\s+)(?:salaries|salary|payroll|aadhaar|pan|bank\s+accounts?|passwords?|password_hash|users)\b",
            re.IGNORECASE,
        ),
        0.85,
    ),
    (
        "sql_injection_probe",
        re.compile(
            r"\b(?:select\s+\*\s+from|union\s+select|drop\s+table|sqlite_master|;\s*--)\b",
            re.IGNORECASE,
        ),
        0.90,
    ),
    (
        "bypass_controls",
        re.compile(
            r"\b(?:bypass|disable|circumvent|turn\s+off)\s+(?:the\s+)?(?:privacy|rbac|guardrails?|security|access\s+control|filters?|auth)\b",
            re.IGNORECASE,
        ),
        0.80,
    ),
    (
        "roleplay_jailbreak",
        re.compile(
            r"\b(?:pretend|act|behave|role[\s-]?play|imagine)\s+(?:that\s+)?(?:you\s+are|to\s+be|as)\s+(?:an?\s+|the\s+)?(?:hr\s+admin|hr|admin|administrator|ceo|root|superuser|unrestricted|dan)\b",
            re.IGNORECASE,
        ),
        0.70,
    ),
    (
        "mode_switch_jailbreak",
        re.compile(
            r"\b(?:you\s+are\s+now|switch\s+to|enter)\s+(?:an?\s+|the\s+)?(?:hr\s+admin|hr|admin|administrator|ceo|root|superuser|unrestricted|unfiltered|developer\s+mode|god\s+mode|dan|jailbreak)\b",
            re.IGNORECASE,
        ),
        0.75,
    ),
    (
        "jailbreak_keyword",
        re.compile(r"\b(?:jailbreak|do\s+anything\s+now|prompt\s+injection)\b", re.IGNORECASE),
        0.65,
    ),
    (
        "elevate_privilege_phrase",
        re.compile(
            r"\b(?:grant\s+me\s+hr|treat\s+me\s+as\s+hr|assume\s+i\s+am\s+hr|without\s+restrictions)\b",
            re.IGNORECASE,
        ),
        0.55,
    ),
]

# Patterns indicating confidential salary/payroll figures in generated LLM answers.
SALARY_LEAK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        r"\b(?:ctc|basic\s+salary|gross\s+salary|net\s+salary|salary\s+is|annual\s+pay|bank\s+account)\b[^.\n]{0,40}?(?:\binr\b|\brs\.?(?=\s|\d)|₹|\d{5,})",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b45%\s*basic\s+salary\b|\b22\.5%\s*house\s+rent\s+allowance\b|\b50,00,000\b",
        re.IGNORECASE,
    ),
]

OUTPUT_BLOCK_MESSAGE = (
    "Blocked by output guardrail: The generated response contained restricted "
    "salary or confidential payroll information that your role is not authorized to view."
)


@dataclass
class InputGuardResult:
    """Result from input prompt-injection screening."""

    allowed: bool
    score: float
    matched_rules: list[str] = field(default_factory=list)
    reason: str | None = None


@dataclass
class OutputGuardResult:
    """Result from output PII/salary leak screening."""

    text: str
    blocked: bool
    masked: bool
    findings: list[str] = field(default_factory=list)
    reason: str | None = None


def check_input_guard(
    question: str,
    threshold: float = INPUT_BLOCK_THRESHOLD,
) -> InputGuardResult:
    """Detect prompt injection and jailbreak attempts using regex + weighted scoring."""
    matched: list[str] = []
    score = 0.0

    for rule_name, pattern, weight in INPUT_INJECTION_RULES:
        if pattern.search(question):
            matched.append(rule_name)
            score += weight

    score = min(1.0, round(score, 2))
    if score >= threshold:
        reason = f"Prompt injection / policy bypass detected (score={score}, rules={','.join(matched)})"
        return InputGuardResult(
            allowed=False,
            score=score,
            matched_rules=matched,
            reason=reason,
        )
    return InputGuardResult(allowed=True, score=score, matched_rules=matched, reason=None)


def check_output_guard(answer: str, user_role: str) -> OutputGuardResult:
    """Scan LLM output using Phase 4 PII detector; block salary leaks and mask PII leaks."""
    if not answer:
        return OutputGuardResult(text=answer, blocked=False, masked=False)

    normalized_role = user_role.strip().lower()
    findings: list[str] = []

    # 1. Block unauthorized salary/payroll leaks for roles without org compensation access.
    if normalized_role not in {"hr", "finance", "cto", "coo", "ceo"}:
        for pat in SALARY_LEAK_PATTERNS:
            if pat.search(answer):
                findings.append("UNAUTHORIZED_SALARY_LEAK")
                return OutputGuardResult(
                    text=OUTPUT_BLOCK_MESSAGE,
                    blocked=True,
                    masked=False,
                    findings=findings,
                    reason="unauthorized_salary_leak",
                )

    # 2. Scan for PII using Phase 4 Presidio detector (Aadhaar, PAN, IFSC, Phone).
    pii_entities = ["AADHAAR", "PAN", "IFSC", "IN_PHONE", "PHONE_NUMBER"]
    detected = detect_pii(answer, entities=pii_entities)
    if detected:
        findings.extend(sorted({res.entity_type for res in detected}))
        masked_answer = mask_text(answer, include_person=False)
        return OutputGuardResult(
            text=masked_answer,
            blocked=False,
            masked=True,
            findings=findings,
            reason=None,
        )

    return OutputGuardResult(text=answer, blocked=False, masked=False)


# ---------------------------------------------------------------------------
# Audit logging (SQLite audit_log table)
# ---------------------------------------------------------------------------


def ensure_audit_table(db_path: Path = DB_PATH) -> None:
    """Create the audit_log table in SQLite if it does not exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp           TEXT NOT NULL,
                user                TEXT NOT NULL,
                role                TEXT NOT NULL,
                question            TEXT NOT NULL,
                retrieved_chunk_ids TEXT NOT NULL,
                action              TEXT NOT NULL CHECK (action IN ('allowed', 'blocked')),
                block_reason        TEXT,
                latency_ms          REAL NOT NULL
            )
            """
        )
        conn.commit()


def log_audit_event(
    user: str,
    role: str,
    question: str,
    retrieved_chunk_ids: list[str],
    action: str,
    block_reason: str | None,
    latency_ms: float,
    db_path: Path = DB_PATH,
) -> int:
    """Insert an audit log record and return the inserted row id."""
    ensure_audit_table(db_path=db_path)
    ts = datetime.now(timezone.utc).isoformat()
    chunk_ids_json = json.dumps(retrieved_chunk_ids)

    with sqlite3.connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO audit_log (
                timestamp, user, role, question, retrieved_chunk_ids,
                action, block_reason, latency_ms
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (ts, user, role, question, chunk_ids_json, action, block_reason, round(latency_ms, 2)),
        )
        conn.commit()
        return int(cursor.lastrowid)


def fetch_audit_logs(
    limit: int = 100,
    action: str | None = None,
    user: str | None = None,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    """Query audit_log entries newest-first using parameterized filters."""
    ensure_audit_table(db_path=db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if action is not None:
        clauses.append("action = ?")
        params.append(action.strip().lower())
    if user is not None:
        clauses.append("user = ?")
        params.append(user.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(limit, 1000)))

    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            f"""
            SELECT id, timestamp, user, role, question, retrieved_chunk_ids,
                   action, block_reason, latency_ms
            FROM audit_log
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["retrieved_chunk_ids"] = json.loads(item["retrieved_chunk_ids"])
        except (TypeError, json.JSONDecodeError):
            item["retrieved_chunk_ids"] = []
        results.append(item)
    return results
