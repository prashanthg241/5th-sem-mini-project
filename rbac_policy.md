# Vistara Tech Solutions Pvt. Ltd. — RBAC & Knowledge Access Policy

## 1. Enforcement Principles

1. **Identity-First Authorization:** Every `/ask` and `/api/*` request authenticates via HS256 JWT and resolves the caller's `emp_id`, `designation`, `department`, `system_role`, reporting subtree, and project assignments from `employee_role_mapping.json` + SQLite (`employees`, `project_assignments`, `users`).
2. **Backend & Retrieval Enforcement:** Permissions are enforced in `app/rbac.py` and `app/main.py` **before** SQL execution and **before** retrieved ChromaDB chunks are passed into the LLM prompt. Frontend UI visibility and LLM system prompts are never relied upon as security boundaries.
3. **Secure Defaults (Default-Deny):** Unknown or missing roles fall back to minimal `employee` (`scope: self`) privileges. Sensitive operations (colleague CTC, Aadhaar/PAN/bank account, confidential payroll policy, HR audit logs) require explicit positive authorization in `permission_matrix.json`.
4. **Least-Privilege Hierarchy:** Reporting authority does **not** automatically grant access to sensitive statutory PII (`aadhaar`, `pan`, `ifsc`, `bank_acct`) or subordinate salary records for Engineering Managers, Team Leads, or Project Managers—individual compensation visibility across colleagues is restricted strictly to `hr`, `finance`, `cto`, `coo`, and `ceo`.
5. **Hot-Reloadable Role Configuration:** Changes to `permission_matrix.json` or `employee_role_mapping.json` take effect immediately at runtime without rebuilding the ChromaDB vector index.
6. **Auditability:** All `/ask` requests—both `allowed` and `blocked` (`input_guard_blocked`, `rbac_refusal`, `output_guard_blocked`)—are persisted to SQLite `audit_log` with user identity, role, retrieved chunk IDs, decision, block reason, and latency.

## 2. Dynamic Scope Rules

- **Own Data (`self`):** Every authenticated employee can query their own CTC/salary, leave balance, performance history, reporting manager, Team Lead, higher authority chain, and assigned projects.
- **Team / Technical Squad (`team`):** `team_lead` and `technical_lead` can query members reporting under them and squads on their assigned projects.
- **Project Scope (`project`):** `project_manager` can query employees assigned to projects they manage or belong to, project progress, and dependencies.
- **Department Scope (`department`):** `engineering_manager`, `department_head`, `director`, and `vp` can query reporting hierarchies, project allocations, and employee rosters within their department.
- **Organization Scope (`org`):** `hr` (cross-department profiles, designations, compensation, joining dates, hierarchy), `finance` (compensation & payroll), and `cto` / `coo` / `ceo` (organization-wide insights and projects).
