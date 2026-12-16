"""Identity-aware & hierarchy-aware RBAC engine for Vistara Tech Solutions.

Single source of truth:
- permission_matrix.json
- employee_role_mapping.json

Supports hot-reloading whenever either JSON file changes on disk, without
requiring a ChromaDB rebuild or server restart. Enforces permissions at both
backend SQL/tool routing and pre-LLM RAG retrieval layers.
"""

from __future__ import annotations

import json
import sqlite3
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PERMISSION_MATRIX_PATH = PROJECT_ROOT / "permission_matrix.json"
ROLE_MAPPING_PATH = PROJECT_ROOT / "employee_role_mapping.json"
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "hrms.db"

_matrix_cache: tuple[float, dict[str, Any]] | None = None
_mapping_cache: tuple[float, dict[str, dict[str, Any]]] | None = None


def load_permission_matrix() -> dict[str, Any]:
    """Load permission_matrix.json with mtime-based hot reload."""
    global _matrix_cache
    if not PERMISSION_MATRIX_PATH.exists():
        return {"default_role": "employee", "default_deny": True, "roles": {}}
    mtime = PERMISSION_MATRIX_PATH.stat().st_mtime
    if _matrix_cache is None or _matrix_cache[0] != mtime:
        data = json.loads(PERMISSION_MATRIX_PATH.read_text(encoding="utf-8"))
        _matrix_cache = (mtime, data)
    return _matrix_cache[1]


def load_employee_role_mapping() -> dict[str, dict[str, Any]]:
    """Load employee_role_mapping.json indexed by emp_id with mtime hot reload."""
    global _mapping_cache
    if not ROLE_MAPPING_PATH.exists():
        return {}
    mtime = ROLE_MAPPING_PATH.stat().st_mtime
    if _mapping_cache is None or _mapping_cache[0] != mtime:
        raw = json.loads(ROLE_MAPPING_PATH.read_text(encoding="utf-8"))
        by_id = {
            str(e["emp_id"]).upper(): e
            for e in raw.get("employees", [])
            if e.get("emp_id")
        }
        _mapping_cache = (mtime, by_id)
    return _mapping_cache[1]


def resolve_effective_role(emp_id: str, token_role: str) -> str:
    """Resolve system role from employee_role_mapping.json (falling back to token role / default)."""
    matrix = load_permission_matrix()
    roles_dict = matrix.get("roles", {})
    default_role = str(matrix.get("default_role", "employee")).lower()

    mapping = load_employee_role_mapping()
    mapped = mapping.get(emp_id.strip().upper())
    if mapped and mapped.get("system_role"):
        candidate = str(mapped["system_role"]).strip().lower()
        if candidate in roles_dict:
            return candidate

    normalized_token = token_role.strip().lower()
    if normalized_token in roles_dict:
        return normalized_token
    return default_role


def get_role_permissions(role: str) -> dict[str, Any]:
    """Return permission dictionary for role, defaulting securely to least privilege."""
    matrix = load_permission_matrix()
    roles_dict = matrix.get("roles", {})
    default_role = str(matrix.get("default_role", "employee")).lower()
    normalized = role.strip().lower()
    if normalized in roles_dict:
        return dict(roles_dict[normalized])
    return dict(
        roles_dict.get(
            default_role,
            {
                "scope": "self",
                "can_view_own_compensation": True,
                "can_view_others_compensation": False,
                "can_view_leave_balances": "self",
                "can_view_performance": "self",
                "can_view_pii": "self",
                "can_view_team_members": False,
                "can_view_project_assignments": "assigned_projects",
                "can_view_department_hierarchy": "own_chain",
                "can_view_department_roster": False,
                "can_view_org_overview": False,
                "can_view_audit_logs": False,
                "allowed_rag_sensitivities": ["public", "internal"],
            },
        )
    )


@dataclass(frozen=True)
class UserScope:
    """Dynamic organizational and project scope computed for an authenticated employee."""

    emp_id: str
    role: str
    department: str
    designation: str
    direct_reports: list[str]
    subtree_reports: set[str]
    assigned_projects: list[str]
    managed_projects: list[str]
    permissions: dict[str, Any]


def compute_user_scope(
    emp_id: str,
    token_role: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> UserScope:
    """Compute effective role, permissions, reporting subtree, and project scope from SQLite."""
    effective_role = resolve_effective_role(emp_id, token_role)
    perms = get_role_permissions(effective_role)

    clean_id = emp_id.strip().upper()
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        emp_rows = conn.execute(
            "SELECT emp_id, dept, designation, manager_id FROM employees"
        ).fetchall()
        proj_rows = conn.execute(
            "SELECT project_id, project_manager_id, technical_lead_id, team_lead_id, executive_sponsor_id FROM projects"
        ).fetchall()
        assign_rows = conn.execute(
            "SELECT project_id FROM project_assignments WHERE upper(emp_id) = upper(?)",
            (clean_id,),
        ).fetchall()

    children: dict[str, list[str]] = {}
    self_row: sqlite3.Row | None = None
    for r in emp_rows:
        if r["emp_id"].upper() == clean_id:
            self_row = r
        mgr = r["manager_id"]
        if mgr:
            children.setdefault(mgr.upper(), []).append(r["emp_id"].upper())

    direct_reports = sorted(children.get(clean_id, []))
    subtree: set[str] = set()
    queue: deque[str] = deque(direct_reports)
    while queue:
        curr = queue.popleft()
        if curr not in subtree:
            subtree.add(curr)
            queue.extend(children.get(curr, []))

    assigned_projects = {r["project_id"] for r in assign_rows}
    managed_projects: set[str] = set()
    for p in proj_rows:
        leaders = {
            str(p["project_manager_id"] or "").upper(),
            str(p["technical_lead_id"] or "").upper(),
            str(p["team_lead_id"] or "").upper(),
            str(p["executive_sponsor_id"] or "").upper(),
        }
        if clean_id in leaders:
            managed_projects.add(p["project_id"])
            assigned_projects.add(p["project_id"])

    return UserScope(
        emp_id=clean_id,
        role=effective_role,
        department=str(self_row["dept"]) if self_row else "",
        designation=str(self_row["designation"]) if self_row else "",
        direct_reports=direct_reports,
        subtree_reports=subtree,
        assigned_projects=sorted(assigned_projects),
        managed_projects=sorted(managed_projects),
        permissions=perms,
    )


def chroma_where_for_permissions(perms: dict[str, Any], role: str) -> dict[str, Any] | None:
    """Build ChromaDB metadata filter from permission_matrix.json."""
    allowed_sens = list(perms.get("allowed_rag_sensitivities") or ["public", "internal"])
    if "confidential" in allowed_sens:
        return None
    if role in {"engineering_manager", "manager"}:
        return {
            "$or": [
                {"sensitivity": {"$in": allowed_sens}},
                {"allowed_role": "manager"},
            ]
        }
    return {"sensitivity": {"$in": allowed_sens}}


def filter_retrieved_chunks(
    chunk_ids: list[str],
    docs: list[str],
    metas: list[dict[str, Any]],
    distances: list[float],
    perms: dict[str, Any],
) -> tuple[list[str], list[str], list[dict[str, Any]], list[float]]:
    """Pre-LLM RBAC enforcement: drop any chunk exceeding the user's allowed sensitivities."""
    allowed_sens = set(perms.get("allowed_rag_sensitivities") or ["public", "internal"])
    f_ids: list[str] = []
    f_docs: list[str] = []
    f_metas: list[dict[str, Any]] = []
    f_dists: list[float] = []

    for cid, doc, meta, dist in zip(chunk_ids, docs, metas, distances):
        m = meta or {}
        sens = str(m.get("sensitivity", "internal")).lower()
        if sens not in allowed_sens:
            continue
        f_ids.append(cid)
        f_docs.append(doc)
        f_metas.append(m)
        f_dists.append(float(dist))

    return f_ids, f_docs, f_metas, f_dists
