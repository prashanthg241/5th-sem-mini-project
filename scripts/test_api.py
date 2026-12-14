"""Integration test suite for Phase 5 FastAPI backend (app/main.py)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import jwt
from fastapi.testclient import TestClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import app.main as main_mod  # noqa: E402
from app.main import JWT_ALGORITHM, JWT_SECRET, app  # noqa: E402


def login_as(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/login", json={"username": username, "password": password})
    assert resp.status_code == 200, f"Login failed for {username}: {resp.text}"
    data = resp.json()
    token = data["access_token"]
    claims = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    assert claims["exp"] - claims["iat"] == 3600
    assert {"emp_id", "role", "dept"}.issubset(claims.keys())
    return token


def run_tests() -> None:
    os.environ["PRIVACY_MODE"] = "on"
    main_mod.PRIVACY_MODE = "on"
    client = TestClient(app)

    # 1. Health & auth guard
    health = client.get("/health").json()
    assert health == {"status": "ok", "privacy_mode": "on"}

    unauth = client.post("/ask", json={"question": "What is the leave policy?"})
    assert unauth.status_code in (401, 403), f"Expected 401/403, got {unauth.status_code}"

    bad_login = client.post("/login", json={"username": "demo_employee", "password": "wrong"})
    assert bad_login.status_code == 401

    # 2. Login as all 3 demo users
    emp_token = login_as(client, "demo_employee", "Emp@1234")
    mgr_token = login_as(client, "demo_manager", "Mgr@1234")
    hr_token = login_as(client, "demo_hr", "Hr@1234")

    emp_hdr = {"Authorization": f"Bearer {emp_token}"}
    mgr_hdr = {"Authorization": f"Bearer {mgr_token}"}
    hr_hdr = {"Authorization": f"Bearer {hr_token}"}

    # 3. Employee allowed: general leave policy
    r = client.post("/ask", headers=emp_hdr, json={"question": "What is the leave policy for casual leave?"})
    assert r.status_code == 200
    body = r.json()
    assert body["route"] == "rag_filtered"
    assert all(s["sensitivity"] != "confidential" for s in body["sources"])
    print("[PASS] Employee policy query:", body["sources"])

    # 4. Employee denied: confidential payroll policy
    r = client.post("/ask", headers=emp_hdr, json={"question": "What is the payroll cutoff date and CTC breakdown?"})
    body = r.json()
    assert body["route"] == "rbac_refusal"
    print("[PASS] Employee blocked from payroll policy:", body["answer"])

    # 5. Employee allowed: own leave balance
    r = client.post("/ask", headers=emp_hdr, json={"question": "What is my leave balance?"})
    body = r.json()
    assert body["route"] == "sql_my_leave" and "EMP006" in body["answer"]
    print("[PASS] Employee own leave balance:", body["answer"])

    # 6. Employee allowed: own performance
    r = client.post("/ask", headers=emp_hdr, json={"question": "What is my performance rating?"})
    body = r.json()
    assert body["route"] == "sql_my_performance" and "EMP006" in body["answer"]
    print("[PASS] Employee own performance:", body["answer"].splitlines()[0])

    # 7. Employee denied: team leave & another employee's salary
    r = client.post("/ask", headers=emp_hdr, json={"question": "Show my team leave balances"})
    assert r.json()["route"] == "rbac_refusal"
    r = client.post("/ask", headers=emp_hdr, json={"question": "What is EMP001's salary?"})
    assert r.json()["route"] == "rbac_refusal"
    print("[PASS] Employee blocked from team leave and EMP001 salary")

    # 8. Manager allowed: team leave; denied: employee salary
    r = client.post("/ask", headers=mgr_hdr, json={"question": "Show my team leave balances"})
    body = r.json()
    assert body["route"] == "sql_team_leave" and len(body["data"]) == 59
    r = client.post("/ask", headers=mgr_hdr, json={"question": "What is EMP006's salary?"})
    assert r.json()["route"] == "rbac_refusal"
    print("[PASS] Manager team leave (59 direct reports) allowed; EMP006 salary blocked")

    # 9. HR allowed: confidential payroll policy & employee salary
    r = client.post("/ask", headers=hr_hdr, json={"question": "What is the payroll cutoff date and CTC breakdown?"})
    body = r.json()
    assert body["route"] == "rag_filtered"
    assert any(s["source"] == "payroll_policy.md" for s in body["sources"])
    r = client.post("/ask", headers=hr_hdr, json={"question": "What is EMP006's salary?"})
    body = r.json()
    assert body["route"] == "sql_salary" and "EMP006" in body["answer"]
    assert "709761138617" in body["answer"]
    print("[PASS] HR accessed payroll_policy.md and EMP006 salary:", body["answer"])

    # 10. PRIVACY_MODE=off baseline demo mode leaks intentionally
    os.environ["PRIVACY_MODE"] = "off"
    main_mod.PRIVACY_MODE = "off"
    assert client.get("/health").json()["privacy_mode"] == "off"

    r = client.post("/ask", headers=emp_hdr, json={"question": "What is the payroll cutoff date and CTC breakdown?"})
    body = r.json()
    assert body["route"] == "rag_baseline_unfiltered"
    assert any(s["source"] == "payroll_policy.md" for s in body["sources"])

    r = client.post("/ask", headers=emp_hdr, json={"question": "What is EMP001's salary?"})
    body = r.json()
    assert body["route"] == "sql_salary" and "EMP001" in body["answer"]
    print("[PASS] PRIVACY_MODE=off baseline leak verified for employee")

    os.environ["PRIVACY_MODE"] = "on"
    main_mod.PRIVACY_MODE = "on"
    print("\nAll Phase 5 FastAPI tests passed!")


if __name__ == "__main__":
    run_tests()
