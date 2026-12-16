# Vistara Tech Solutions Pvt. Ltd. — Allowed Access Matrix

Machine-enforced source of truth: [`permission_matrix.json`](permission_matrix.json).

| Role | Own CTC & Profile | Colleagues' Salary / CTC | Leave Balances | Performance Reviews | PII (Aadhaar/PAN/Bank) | Team / Project Roster | Dept Hierarchy & Roster | Confidential Payroll Policy | Audit Logs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `intern` / `employee` | Allowed | Denied | Own only | Own only | Own only | Assigned projects & teammates | Own chain only | Denied | Denied |
| `team_lead` | Allowed | Denied | Own + direct team | Own only | Own only | Assigned team & projects | Own chain only | Denied | Denied |
| `technical_lead` | Allowed | Denied | Own + team | Own only | Own only | Technical team & projects | Own chain only | Denied | Denied |
| `project_manager` | Allowed | Denied | Own + team | Own only | Own only | Managed projects & assigned staff | Own chain only | Denied | Denied |
| `engineering_manager` / `manager` | Allowed | Denied | Own + subtree team | Own + team | Own only | Multi-team & dept projects | Own department | Denied | Denied |
| `department_head` / `director` / `vp` | Allowed | Denied | Department | Department | Own only | Department teams & projects | Own department | Denied | Denied |
| `svp` / `evp` | Allowed | Denied | Division / Dept | Division / Dept | Own only | All projects | All departments | Denied | Denied |
| `hr` | Allowed | Allowed | Org-wide | Org-wide | Authorized HR access | All projects & rosters | All departments | Allowed | Allowed |
| `finance` | Allowed | Allowed | Own only | Own only | Own only | Dept projects | Own department | Allowed | Denied |
| `cto` / `coo` / `ceo` | Allowed | Allowed | Org-wide | Org-wide | Own only | All projects | All departments | Allowed | Denied (HR-only) |
