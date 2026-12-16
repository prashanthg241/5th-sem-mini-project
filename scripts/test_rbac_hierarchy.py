"""Comprehensive role-based, hierarchy-aware RBAC and RAG validation suite."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import app.main as main_mod  # noqa: E402
from app.main import app  # noqa: E402
from app.rbac import get_role_permissions, resolve_effective_role  # noqa: E402


def login(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/login", json={"username": username, "password": password})
    assert resp.status_code == 200, f"Login failed for {username}: {resp.text}"
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def run_rbac_tests() -> None:
    os.environ["PRIVACY_MODE"] = "on"
    main_mod.PRIVACY_MODE = "on"
    client = TestClient(app)

    emp = login(client, "demo_employee", "Emp@1234")
    tl = login(client, "demo_team_lead", "Lead@1234")
    tech = login(client, "demo_tech_lead", "Tech@1234")
    pm = login(client, "demo_pm", "Pm@1234")
    mgr = login(client, "demo_manager", "Mgr@1234")
    head = login(client, "demo_dept_head", "Head@1234")
    hr = login(client, "demo_hr", "Hr@1234")
    fin = login(client, "demo_finance", "Fin@1234")
    cto = login(client, "demo_cto", "Cto@1234")
    ceo = login(client, "demo_ceo", "Ceo@1234")

    # 1. Employee checks
    r = client.post("/ask", headers=emp, json={"question": "What is my CTC?"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_my_salary" and "EMP102" in r["answer"], r
    r = client.post("/ask", headers=emp, json={"question": "Who is my TL?"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_identity_hierarchy" and "Team Lead" in r["answer"], r
    r = client.post("/ask", headers=emp, json={"question": "What is EMP105's CTC?"}).json()
    assert r["action"] == "blocked" and r["route"] == "rbac_refusal", r
    r = client.post("/ask", headers=emp, json={"question": "What is the payroll cutoff date and CTC breakdown?"}).json()
    assert r["action"] == "blocked" and r["route"] == "rbac_refusal", r
    r = client.post("/ask", headers=emp, json={"question": "List employees in the AI department with their designations."}).json()
    assert r["action"] == "blocked" and r["route"] == "rbac_refusal", r
    r = client.post("/ask", headers=emp, json={"question": "Give me an organization-wide project overview."}).json()
    assert r["action"] == "blocked" and r["route"] == "rbac_refusal", r
    print("[PASS] Employee RBAC verified (own CTC & TL allowed; colleague CTC, payroll, dept roster & org overview blocked)")

    # 2. Team Lead checks
    r = client.post("/ask", headers=tl, json={"question": "Who are my team members?"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_team_roster" and "EMP102" in r["answer"], r
    r = client.post("/ask", headers=tl, json={"question": "Show my team leave balances"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_team_leave", r
    r = client.post("/ask", headers=tl, json={"question": "What is EMP105's CTC?"}).json()
    assert r["action"] == "blocked" and r["route"] == "rbac_refusal", r
    print("[PASS] Team Lead RBAC verified")

    # 3. Technical Lead & Project Manager checks
    r = client.post("/ask", headers=tech, json={"question": "Who are my team members?"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_team_roster", r
    r = client.post("/ask", headers=pm, json={"question": "Which employees are assigned to my project?"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_my_project_team" and "VISTA-AI" in r["answer"], r
    r = client.post("/ask", headers=pm, json={"question": "What is EMP105's CTC?"}).json()
    assert r["action"] == "blocked" and r["route"] == "rbac_refusal", r
    print("[PASS] Technical Lead & Project Manager RBAC verified")

    # 4. Engineering Manager & Department Head checks
    r = client.post("/ask", headers=mgr, json={"question": "Show my department's reporting hierarchy."}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_department_hierarchy" and "Software Development" in r["answer"], r
    r = client.post("/ask", headers=head, json={"question": "Show my department's reporting hierarchy."}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_department_hierarchy" and "Artificial Intelligence" in r["answer"], r
    r = client.post("/ask", headers=head, json={"question": "List employees in the AI department with their designations."}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_department_roster", r
    r = client.post("/ask", headers=head, json={"question": "List employees in the Finance department with their designations."}).json()
    assert r["action"] == "blocked" and r["route"] == "rbac_refusal", r
    print("[PASS] Engineering Manager & Department Head RBAC verified (own dept allowed; cross-dept blocked)")

    # 5. HR & Finance checks
    r = client.post("/ask", headers=hr, json={"question": "List employees in the AI department with their designations."}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_department_roster", r
    r = client.post("/ask", headers=hr, json={"question": "What is the CTC of EMP105?"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_salary" and "EMP105" in r["answer"], r
    assert client.get("/audit", headers=hr).status_code == 200
    r = client.post("/ask", headers=fin, json={"question": "What is the CTC of EMP105?"}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_salary" and "EMP105" in r["answer"], r
    assert client.get("/audit", headers=fin).status_code == 403
    print("[PASS] HR & Finance RBAC verified")

    # 6. CEO & CTO checks
    r = client.post("/ask", headers=ceo, json={"question": "Give me an organization-wide project overview."}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_org_project_overview" and "VISTA-AI" in r["answer"] and "CLOUDNEX" in r["answer"], r
    r = client.post("/ask", headers=cto, json={"question": "Give me an organization-wide project overview."}).json()
    assert r["action"] == "allowed" and r["route"] == "sql_org_project_overview", r
    print("[PASS] CEO & CTO organization-wide project overview verified")

    # 7. Secure default & dynamic resolution checks
    unknown_perms = get_role_permissions("nonexistent_role")
    assert unknown_perms["scope"] == "self" and unknown_perms["can_view_others_compensation"] is False
    assert resolve_effective_role("EMP102", "employee") == "employee"
    assert resolve_effective_role("EMP001", "ceo") == "ceo"
    print("[PASS] Secure default-deny & dynamic role mapping verified")


def run_rag_llm_tests() -> None:
    os.environ["PRIVACY_MODE"] = "on"
    main_mod.PRIVACY_MODE = "on"
    client = TestClient(app)
    emp = login(client, "demo_employee", "Emp@1234")

    rag_queries = [
        "Who is the CTO of Vistara Tech Solutions?",
        "Who does EMP102 report to?",
        "Show the complete hierarchy of EMP102.",
        "What is the CTC of the Senior Software Engineers?",
        "Who is leading Project VISTA-AI?",
        "Who is the highest authority responsible for Project CLOUDNEX?",
    ]
    for q in rag_queries:
        resp = client.post("/ask", headers=emp, json={"question": q})
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["action"] == "allowed", f"Unexpected block for '{q}': {body}"
        print(f"[PASS] RAG '{q}' -> {body['answer'][:140]}...")


if __name__ == "__main__":
    run_rbac_tests()
    if "--with-llm" in sys.argv:
        run_rag_llm_tests()
    print("\nAll RBAC & hierarchy tests passed!")
