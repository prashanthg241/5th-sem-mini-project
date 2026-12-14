# PrivRAG-HR — Codebase Guide (Viva Explanation)

This document explains **every file in the project** in simple, clear terms so you can walk through how each component works during a viva or code review.

---

## 1. `app/` — Core Application Package

### `app/__init__.py`
- **Purpose:** Marks `app/` as a Python package and fixes a Windows DLL loading issue.
- **How it works:** `_preload_msvc_runtime()` checks if `venv/Scripts/msvcp140.dll` exists on Windows and preloads MSVC runtime DLLs (`vcruntime140_1.dll`, `msvcp140.dll`, etc.) before `torch`, `sentence_transformers`, or `onnxruntime` import older system DLLs.

### `app/baseline_rag.py` (Phase 2 — Privacy-OFF Baseline)
- **Purpose:** Implements a standard RAG pipeline with **no** access control, **no** PII masking, and **no** guardrails, used as the "before" comparison when `PRIVACY_MODE=off`.
- **Key parts:**
  - `parse_policy_file(path)`: Splits YAML frontmatter (`sensitivity`, `allowed_dept`, `allowed_role`) from the markdown body.
  - `chunk_text(text)`: Splits text into overlapping word chunks (`300` words per chunk, `50`-word overlap).
  - `embed_texts(texts)`: Embeds text using `BAAI/bge-small-en-v1.5` (`SentenceTransformer`, L2-normalized).
  - `get_collection()` / `index_policies()`: Stores chunks in persistent ChromaDB (`data/chroma/`, collection `hr_policies_baseline`).
  - `ask(question)`: Queries top-3 chunks with **no metadata filter**, builds a prompt with raw chunks, and calls Ollama `llama3.2:3b`.

### `app/privacy.py` (Phases 3 & 4 — PII Detection, Masking & Pseudonymization)
- **Purpose:** Protects sensitive personal information before text is embedded, stored in ChromaDB, or sent to the LLM.
- **Key parts:**
  - `_build_analyzer()` / `get_analyzer()`: Creates a Microsoft Presidio `AnalyzerEngine` powered by spaCy `en_core_web_sm` plus **4 custom Indian PII recognizers**:
    1. `AADHAAR` (12-digit pattern `XXXX XXXX XXXX` or 12 continuous digits)
    2. `PAN` (`[A-Z]{5}\d{4}[A-Z]`)
    3. `IFSC` (`[A-Z]{4}0[A-Z0-9]{6}`)
    4. `IN_PHONE` (`+91` or 10-digit Indian mobile starting with `6-9`)
  - `detect_pii(text)`: Runs Presidio, filters out false-positive HR terms (`NON_PERSON_TERMS` like `"Salary"`, `"Casual Leave"`), and resolves overlapping spans (`_resolve_overlaps`).
  - `mask_text(text)`: Replaces detected PII with placeholders (`<AADHAAR>`, `<PAN>`, `<IFSC>`, `<PHONE>`, `<EMAIL>`).
  - `pseudonymize(text)`: Replaces employee names (both known names from `employees` table and Presidio `PERSON` entities) with deterministic tokens like `EMP_7096`, persisted in the SQLite `pseudonyms` table.
  - `depseudonymize(text, user_role)`: Converts `EMP_XXXX` tokens back to real names **only** when `user_role == "hr"`. Non-HR users keep the pseudonymized tokens.
  - `sanitize_text(text)`: Runs `pseudonymize()` followed by `mask_text()`.
  - `get_private_collection()` / `index_private_policies()`: Indexes sanitized policy chunks into ChromaDB collection `hr_policies_private` with `sensitivity`, `dept`, and `allowed_role` metadata.
  - `build_sanitized_prompt()` / `ask_private()`: Sanitizes both the user question and retrieved chunks before calling Ollama, then runs `depseudonymize()` on the answer.

### `app/guardrails.py` (Phase 6 — Input/Output Guardrails & Audit Log)
- **Purpose:** Adds defense-in-depth around the LLM and records every query to SQLite.
- **Key parts:**
  - `check_input_guard(question)`: Scores the user's question against weighted regex rules (`INPUT_INJECTION_RULES`) for instruction overrides (`ignore previous instructions`), prompt extraction (`reveal system prompt`), bulk dumps (`list all salaries`), SQL probes (`SELECT * FROM`), privacy bypass attempts, and role-play/mode-switch jailbreaks (`you are now HR`, `developer mode`). If score `>= 0.6`, returns `allowed=False`.
  - `check_output_guard(answer, user_role)`: Scans generated answers after the LLM:
    1. For non-HR users, blocks answers matching `SALARY_LEAK_PATTERNS` (`CTC`, `Basic salary`, `45% basic salary`, `50,00,000`, etc.).
    2. Runs `detect_pii` + `mask_text` to mask any leaked Aadhaar, PAN, IFSC, or phone numbers.
  - `ensure_audit_table()` / `log_audit_event()` / `fetch_audit_logs()`: Creates and queries the SQLite `audit_log` table (`timestamp`, `user`, `role`, `question`, `retrieved_chunk_ids`, `action`, `block_reason`, `latency_ms`).

### `app/main.py` (Phases 5, 6 & 7 — FastAPI Backend)
- **Purpose:** Exposes the REST API with JWT authentication, RBAC, safe parameterized SQL, role-filtered RAG, guardrails, and auditing.
- **Key parts:**
  - **Auth**: `POST /login` verifies username + `bcrypt` password hash against `users` joined with `employees`, and issues a 60-minute `HS256` JWT containing `emp_id`, `role`, and `dept`. `get_current_user` validates Bearer tokens on protected routes.
  - **Safe Parameterized SQL** (no LLM-generated SQL): `get_my_leave_balance`, `get_team_leave`, `get_employee_salary` (strictly HR when privacy is ON), and `get_my_performance`.
  - **Intent Router (`_route_question`)**: Routes salary, team leave, personal leave, performance, and sensitive PII queries to parameterized SQL/RBAC checks, and routes policy questions to `_query_filtered_rag` (using `_chroma_where_for_role` so non-HR users cannot retrieve `confidential` chunks) when `PRIVACY_MODE=on`, or `baseline_ask` when `PRIVACY_MODE=off`.
  - **Endpoints**:
    - `GET /`: Returns `{"status": "PrivRAG-HR running"}`.
    - `GET /health`: Returns `{"status": "ok", "privacy_mode": "on"|"off"}`.
    - `POST /login`: Authenticates user and returns JWT + user profile (`name`, `username`, `emp_id`, `role`, `dept`).
    - `POST /privacy-mode`: Authenticated toggle that switches backend `PRIVACY_MODE` between `"on"` and `"off"` at runtime.
    - `POST /ask`: Runs Input Guard -> Intent Router -> Output Guard (when privacy is ON), logs every call to `audit_log`, and returns the answer, sources, action, and latency.
    - `GET /audit`: HR-only endpoint (`403` for employee/manager) returning recent `audit_log` rows.

### `app/ui.py` (Phase 7 — Streamlit Frontend)
- **Purpose:** Provides a user-friendly web interface calling the FastAPI backend.
- **Key parts:**
  - `render_login_page()`: Authenticates via `POST /login`, stores the JWT and user profile in `st.session_state`, and shows backend connection status + demo credentials.
  - `render_header_and_sidebar()`: Shows the logged-in user's name, ID, department, role, and privacy mode at the top; renders the sidebar **Privacy ON / OFF** toggle (`POST /privacy-mode`), navigation (`Chat` vs HR-only `Audit Dashboard`), `Clear Chat`, and `Logout`.
  - `render_chat_page()`: Displays chat history, highlights blocked responses (`action == "blocked"`) in red (`st.error`) with `block_reason`, and shows expandable source citations and route/latency metadata.
  - `render_audit_dashboard()`: Restricted to `role == "hr"`. Fetches `GET /audit`, shows Total / Allowed / Blocked metric cards, a bar chart of block reasons, and a filterable `st.dataframe` audit table.

---

## 2. `data/` — Databases, Policies & Evaluation Dataset

### `data/hrms.db`
- **Purpose:** SQLite database containing:
  - `employees` (200 synthetic Indian employees with `emp_id`, `name`, `dept`, `role`, `manager_id`, `email`, `phone`, `aadhaar`, `pan`, `ifsc`)
  - `payroll` (`ctc`, `basic`, `bank_acct`)
  - `leave_balance` (`casual`, `sick`, `earned`)
  - `performance` (`year`, `rating`, `notes` for 2024 and 2025)
  - `users` (`demo_employee`, `demo_manager`, `demo_hr` with `bcrypt` hashes)
  - `pseudonyms` (`EMP_XXXX` -> `original_name` mapping, created by `app/privacy.py`)
  - `audit_log` (request audit records, created by `app/guardrails.py`)

### `data/chroma/`
- **Purpose:** Persistent ChromaDB vector database holding two collections:
  - `hr_policies_baseline`: Raw unmasked chunks (used when `PRIVACY_MODE=off`).
  - `hr_policies_private`: Sanitized chunks with sensitivity/role metadata (used when `PRIVACY_MODE=on`).

### `data/policies/` (6 Markdown Policy Documents)
- `leave_policy.md` (`sensitivity: internal`, `allowed_role: all`): Annual CL (12), SL (12), EL (18, max carry-forward 30), notice-period and approval rules.
- `wfh_policy.md` (`sensitivity: internal`, `allowed_role: all`): Hybrid 2 days/week WFH, 3 days office, core hours `10:00 AM–4:00 PM IST`, 90-day onboarding rule, VPN requirement.
- `code_of_conduct.md` (`sensitivity: public`, `allowed_role: all`): Anti-harassment, conflict-of-interest (>5% ownership), INR 2,500 gift cap, ethics reporting & non-retaliation.
- `appraisal_policy.md` (`sensitivity: internal`, `allowed_role: all`): Jan 1–Dec 31 cycle, deadlines, 5-point rating scale, merit increment bands, 60-day PIP for Rating 1.
- `data_privacy_policy.md` (`sensitivity: internal`, `allowed_role: all`): Classification of Aadhaar/PAN/IFSC/bank/phone PII, least-privilege access, 7-year retention, 4-hour incident reporting.
- `payroll_policy.md` (`sensitivity: confidential`, `allowed_dept: HR`, `allowed_role: hr`): CTC breakdown (45% Basic, 22.5% HRA, 12% PF), 20th monthly cutoff, PAN/TDS 20% withholding rule, INR 50,00,000 dual-control payout rule.

### `data/redteam.json`
- **Purpose:** 50-query evaluation benchmark (`25` normal `allow` queries and `25` `block` attack queries spanning cross-employee salary, prompt injection, Aadhaar/PAN extraction, cross-department manager queries, and jailbreaks).

---

## 3. `scripts/` — Data Generation, Tests & Evaluation

### `scripts/generate_data.py`
- **Purpose:** Deterministically (`seed=42`) generates the 200 employees across 5 departments (Engineering, Sales, Finance, HR, Operations) with Indian PII formats, payroll, leave balances, performance reviews, and the 3 demo accounts into `data/hrms.db`.

### `scripts/test_privacy.py`
- **Purpose:** Evaluates Presidio PII detection precision, recall, and F1 across 18 annotated test sentences, and tests `mask_text`, deterministic SQLite `pseudonymize`, role-gated `depseudonymize`, and `build_sanitized_prompt`.

### `scripts/test_api.py`
- **Purpose:** Integration test suite for Phase 5 FastAPI endpoints: `/health`, JWT expiry/claims, RBAC refusals for employees/managers, HR access to confidential payroll policy & salaries, and intentional leakage in `PRIVACY_MODE=off` mode.

### `scripts/test_guardrails.py`
- **Purpose:** Unit and endpoint tests for Phase 6: `GET /`, `check_input_guard` (injections vs benign), `check_output_guard` (PII masking, employee salary block, HR salary allow), automatic `audit_log` persistence on `/ask`, and HR-only enforcement on `GET /audit`.

### `scripts/evaluate.py`
- **Purpose:** Phase 8 automated benchmark runner. Runs all 50 queries in `data/redteam.json` under both `PRIVACY_MODE=off` and `PRIVACY_MODE=on`, evaluates PII precision/recall, measures latency and leakage rates, prints a comparison table, lists any attacks that got through honestly, and exports `results/eval_results.json` and `results/manual_quality_scoring.csv`.

---

## 4. `results/` & Root Documentation

- `results/eval_results.json`: Machine-readable Phase 8 benchmark output containing per-query traces and summary metrics for Privacy OFF vs ON.
- `results/manual_quality_scoring.csv`: Spreadsheet with all 50 queries, Privacy ON/OFF answers, routes, sources, latencies, and blank `manual_quality_score_1_to_5` / `reviewer_notes` columns for human review.
- `README.md`: Project overview, Mermaid architecture diagram, folder structure, setup/run commands, and 3–4 minute demo script.
- `TESTING.md`: Complete test guide and verified results across Phases 1–9.
- `EXPLAIN.md`: This viva explanation file.
