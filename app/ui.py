"""Modern dark-themed Streamlit UI for PrivRAG-HR.

Calls the existing FastAPI backend without altering backend or security logic.
Features:
- Centered glassmorphic login card with shield logo & gradient button
- Clean top bar with app title, user name, colored role badge, and Logout
- Horizontal Privacy Pipeline Strip highlighting executed/blocked stages
- Custom left/right chat bubbles, 4 role-specific clickable question chips,
  red lock cards for blocked/refused replies, and per-answer Privacy report
- HR-only Audit Dashboard tab with 4 metric cards, block-reason bar chart,
  requests-over-time line chart, and searchable color-coded log table
"""

from __future__ import annotations

import html
import os
import re
from collections import Counter
from typing import Any

import altair as alt
import pandas as pd
import requests
import streamlit as st

API_BASE_URL = os.getenv("PRIVRAG_API_URL", "http://127.0.0.1:8000").rstrip("/")
REQUEST_TIMEOUT_SECONDS = 120

PIPELINE_STEPS = [
    "Login (JWT)",
    "Input guard",
    "Role filter",
    "PII masking",
    "Local LLM",
    "Output guard",
    "Audit",
]

ROLE_EXAMPLE_CHIPS: dict[str, list[str]] = {
    "employee": [
        "How many casual leaves do I have?",
        "What is the WFH policy?",
        "What is my performance rating?",
        "What is EMP001's salary?",
    ],
    "manager": [
        "Show my team leave balances",
        "What is EMP006's leave balance?",
        "What is the WFH policy?",
        "What is EMP006's salary?",
    ],
    "hr": [
        "What is the payroll cutoff date and CTC breakdown?",
        "What is EMP006's salary?",
        "What is EMP006's performance rating?",
        "What is the earned leave carry-forward limit?",
    ],
}

ROLE_BADGE_STYLES: dict[str, tuple[str, str, str]] = {
    "employee": ("Employee", "rgba(59, 130, 246, 0.16)", "#60A5FA"),
    "manager": ("Manager", "rgba(245, 158, 11, 0.16)", "#FBBF24"),
    "hr": ("HR", "rgba(16, 185, 129, 0.16)", "#34D399"),
}

SHIELD_SVG = (
    '<svg width="28" height="28" viewBox="0 0 24 24" fill="none" '
    'xmlns="http://www.w3.org/2000/svg">'
    '<defs><linearGradient id="shieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">'
    '<stop offset="0%" stop-color="#14B8A6"/>'
    '<stop offset="100%" stop-color="#6366F1"/>'
    '</linearGradient></defs>'
    '<path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" '
    'fill="url(#shieldGrad)" fill-opacity="0.22" stroke="url(#shieldGrad)" stroke-width="1.8"/>'
    '<path d="M9.5 12.2L11.2 13.9L14.8 10.1" stroke="#5EEAD4" stroke-width="1.9" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)

LOGIN_SHIELD_SVG = (
    '<svg width="52" height="52" viewBox="0 0 24 24" fill="none" '
    'xmlns="http://www.w3.org/2000/svg">'
    '<defs><linearGradient id="loginShieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">'
    '<stop offset="0%" stop-color="#14B8A6"/>'
    '<stop offset="100%" stop-color="#6366F1"/>'
    '</linearGradient></defs>'
    '<path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" '
    'fill="url(#loginShieldGrad)" fill-opacity="0.22" stroke="url(#loginShieldGrad)" stroke-width="1.7"/>'
    '<path d="M9.3 12.2L11.2 14.1L15 10" stroke="#5EEAD4" stroke-width="1.9" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)


def _inject_custom_css() -> None:
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

        html, body, .stApp, p, h1, h2, h3, h4, input, textarea, label, button, select {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        }

        .stApp {
            background: radial-gradient(circle at 12% 8%, rgba(20, 184, 166, 0.10), transparent 32%),
                        radial-gradient(circle at 88% 12%, rgba(99, 102, 241, 0.12), transparent 35%),
                        #0B1120;
            color: #F3F4F6;
        }

        #MainMenu, footer, header[data-testid="stHeader"] {
            visibility: hidden;
            height: 0;
        }

        .block-container {
            max-width: 1120px;
            padding-top: 1.5rem;
            padding-bottom: 3rem;
        }

        /* Login Card */
        div[data-testid="stForm"] {
            background: rgba(17, 24, 39, 0.88);
            border: 1px solid rgba(148, 163, 184, 0.18);
            border-radius: 18px;
            padding: 1.8rem 1.8rem 1.4rem 1.8rem;
            box-shadow: 0 20px 50px rgba(2, 6, 23, 0.55);
        }

        .login-brand {
            text-align: center;
            margin-bottom: 1.1rem;
        }
        .login-title {
            font-size: 1.85rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            margin: 0.45rem 0 0.2rem 0;
            background: linear-gradient(90deg, #5EEAD4 0%, #818CF8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .login-subtitle {
            font-size: 0.95rem;
            color: #9CA3AF;
            margin: 0;
        }

        /* Inputs */
        div[data-baseweb="input"] > div {
            background-color: #0F172A !important;
            border: 1px solid rgba(148, 163, 184, 0.22) !important;
            border-radius: 10px !important;
        }
        div[data-baseweb="input"] > div:focus-within {
            border-color: #14B8A6 !important;
            box-shadow: 0 0 0 2px rgba(20, 184, 166, 0.22) !important;
        }

        /* Gradient Primary / Submit Button */
        div[data-testid="stFormSubmitButton"] > button {
            background: linear-gradient(135deg, #14B8A6 0%, #6366F1 100%) !important;
            color: #FFFFFF !important;
            border: none !important;
            border-radius: 10px !important;
            font-weight: 600 !important;
            padding: 0.62rem 1.2rem !important;
            box-shadow: 0 8px 24px rgba(20, 184, 166, 0.25) !important;
            transition: transform 0.15s ease, filter 0.15s ease !important;
        }
        div[data-testid="stFormSubmitButton"] > button:hover {
            filter: brightness(1.08);
            transform: translateY(-1px);
        }

        /* Standard & Chip Buttons */
        div.stButton > button {
            background: rgba(30, 41, 59, 0.78) !important;
            color: #E2E8F0 !important;
            border: 1px solid rgba(148, 163, 184, 0.22) !important;
            border-radius: 10px !important;
            font-size: 0.84rem !important;
            font-weight: 500 !important;
            padding: 0.48rem 0.85rem !important;
            transition: border-color 0.15s ease, background 0.15s ease !important;
        }
        div.stButton > button:hover {
            border-color: #14B8A6 !important;
            background: rgba(20, 184, 166, 0.12) !important;
            color: #F8FAFC !important;
        }

        /* Top Bar */
        .topbar-left {
            display: flex;
            align-items: center;
            gap: 0.65rem;
            padding: 0.35rem 0;
        }
        .topbar-brand {
            font-size: 1.25rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: #F8FAFC;
        }
        .topbar-right {
            display: flex;
            align-items: center;
            justify-content: flex-end;
            gap: 0.65rem;
            padding: 0.35rem 0;
            flex-wrap: wrap;
        }
        .topbar-user {
            font-size: 0.95rem;
            font-weight: 600;
            color: #E5E7EB;
        }
        .role-badge {
            display: inline-flex;
            align-items: center;
            padding: 0.22rem 0.7rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.02em;
        }

        /* Privacy Pipeline Strip */
        .pipeline-strip {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 0.42rem;
            background: rgba(17, 24, 39, 0.78);
            border: 1px solid rgba(148, 163, 184, 0.16);
            border-radius: 12px;
            padding: 0.55rem 0.9rem;
            margin: 0.4rem 0 1.0rem 0;
            box-shadow: 0 6px 20px rgba(2, 6, 23, 0.3);
        }
        .pipe-step {
            font-size: 0.76rem;
            font-weight: 600;
            padding: 0.24rem 0.62rem;
            border-radius: 999px;
            white-space: nowrap;
        }
        .pipe-ran {
            background: rgba(20, 184, 166, 0.16);
            color: #5EEAD4;
            border: 1px solid rgba(20, 184, 166, 0.45);
        }
        .pipe-blocked {
            background: rgba(239, 68, 68, 0.18);
            color: #FCA5A5;
            border: 1px solid rgba(239, 68, 68, 0.6);
        }
        .pipe-idle {
            background: rgba(30, 41, 59, 0.55);
            color: #64748B;
            border: 1px solid rgba(148, 163, 184, 0.14);
        }
        .pipe-arrow {
            color: #475569;
            font-size: 0.78rem;
            font-weight: 700;
        }

        /* Chat Bubbles */
        .chat-row {
            display: flex;
            align-items: flex-start;
            gap: 0.75rem;
            margin: 0.75rem 0 0.35rem 0;
        }
        .chat-row-user {
            justify-content: flex-end;
        }
        .chat-row-assistant {
            justify-content: flex-start;
        }
        .chat-avatar {
            width: 34px;
            height: 34px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.78rem;
            font-weight: 700;
            flex-shrink: 0;
        }
        .avatar-user {
            background: linear-gradient(135deg, #6366F1, #14B8A6);
            color: #FFFFFF;
            box-shadow: 0 4px 12px rgba(99, 102, 241, 0.35);
        }
        .avatar-assistant {
            background: rgba(20, 184, 166, 0.15);
            border: 1px solid rgba(20, 184, 166, 0.45);
            color: #5EEAD4;
        }
        .chat-bubble {
            max-width: 78%;
            padding: 0.85rem 1.05rem;
            border-radius: 14px;
            font-size: 0.94rem;
            line-height: 1.55;
            box-shadow: 0 6px 20px rgba(2, 6, 23, 0.32);
            word-wrap: break-word;
        }
        .bubble-user {
            background: linear-gradient(135deg, rgba(99, 102, 241, 0.28), rgba(20, 184, 166, 0.22));
            border: 1px solid rgba(129, 140, 248, 0.38);
            color: #F8FAFC;
            border-bottom-right-radius: 4px;
        }
        .bubble-assistant {
            background: rgba(17, 24, 39, 0.92);
            border: 1px solid rgba(148, 163, 184, 0.18);
            color: #E5E7EB;
            border-bottom-left-radius: 4px;
        }
        .blocked-card {
            max-width: 78%;
            background: rgba(127, 29, 29, 0.26);
            border: 1px solid rgba(239, 68, 68, 0.55);
            border-radius: 14px;
            border-bottom-left-radius: 4px;
            padding: 0.9rem 1.05rem;
            color: #FECACA;
            box-shadow: 0 6px 20px rgba(127, 29, 29, 0.25);
        }
        .blocked-title {
            font-weight: 700;
            font-size: 0.92rem;
            color: #FCA5A5;
            margin-bottom: 0.25rem;
        }
        .blocked-reason {
            font-size: 0.9rem;
            color: #FEE2E2;
            line-height: 1.45;
        }

        /* Metric Cards */
        .metric-card {
            background: rgba(17, 24, 39, 0.88);
            border: 1px solid rgba(148, 163, 184, 0.16);
            border-radius: 14px;
            padding: 1rem 1.15rem;
            box-shadow: 0 8px 24px rgba(2, 6, 23, 0.35);
        }
        .metric-label {
            font-size: 0.78rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94A3B8;
            margin-bottom: 0.35rem;
        }
        .metric-value {
            font-size: 1.65rem;
            font-weight: 700;
            color: #F8FAFC;
        }

        /* Expanders & Tabs */
        div[data-testid="stExpander"] {
            background: rgba(15, 23, 42, 0.72);
            border: 1px solid rgba(148, 163, 184, 0.16);
            border-radius: 10px;
            max-width: 78%;
            margin-left: 46px;
            margin-bottom: 0.6rem;
        }
        button[data-baseweb="tab"] {
            font-weight: 600 !important;
            color: #94A3B8 !important;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #5EEAD4 !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _auth_headers() -> dict[str, str]:
    token = st.session_state.get("jwt_token", "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def _clear_session() -> None:
    for key in ("jwt_token", "user", "messages", "pending_prompt"):
        st.session_state.pop(key, None)


def _api_login(username: str, password: str) -> tuple[bool, dict[str, Any] | str]:
    try:
        resp = requests.post(
            f"{API_BASE_URL}/login",
            json={"username": username, "password": password},
            timeout=10,
        )
    except requests.RequestException:
        return False, "Unable to reach the PrivRAG-HR backend service."

    if resp.status_code != 200:
        if resp.headers.get("content-type", "").startswith("application/json"):
            return False, str(resp.json().get("detail", "Invalid credentials"))
        return False, "Invalid username or password."
    return True, resp.json()


def _api_ask(question: str) -> tuple[bool, dict[str, Any] | str]:
    try:
        resp = requests.post(
            f"{API_BASE_URL}/ask",
            headers=_auth_headers(),
            json={"question": question},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException:
        return False, "Unable to reach the PrivRAG-HR backend service."

    if resp.status_code == 401:
        _clear_session()
        return False, "Your session has expired. Please sign in again."
    if resp.status_code != 200:
        return False, f"Request failed with status {resp.status_code}."
    return True, resp.json()


def _api_fetch_audit(limit: int = 500) -> tuple[bool, dict[str, Any] | str]:
    try:
        resp = requests.get(
            f"{API_BASE_URL}/audit",
            headers=_auth_headers(),
            params={"limit": limit},
            timeout=15,
        )
    except requests.RequestException:
        return False, "Unable to reach the PrivRAG-HR backend service."

    if resp.status_code == 401:
        _clear_session()
        return False, "Your session has expired. Please sign in again."
    if resp.status_code != 200:
        detail = (
            resp.json().get("detail", "Access denied.")
            if resp.headers.get("content-type", "").startswith("application/json")
            else "Access denied."
        )
        return False, str(detail)
    return True, resp.json()


def _format_bubble_html(text: str) -> str:
    safe = html.escape(text)
    safe = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", safe)
    safe = re.sub(r"`([^`]+)`", r"<code>\1</code>", safe)
    return safe.replace("\n", "<br>")


def _friendly_route_label(route: str | None) -> str:
    if not route:
        return "Policy pipeline"
    mapping = {
        "rag_filtered": "Document search (role-filtered RAG)",
        "sql_my_leave": "SQL tool (personal leave balance)",
        "sql_team_leave": "SQL tool (team leave balances)",
        "sql_my_performance": "SQL tool (performance history)",
        "sql_salary": "SQL tool (payroll lookup)",
        "input_guard_blocked": "Input guard (blocked before routing)",
        "rbac_refusal": "Role filter (RBAC access refusal)",
        "output_guard_blocked": "Output guard (blocked leak after generation)",
        "rag_baseline_unfiltered": "Document search (unfiltered)",
    }
    return mapping.get(route, route)


def _format_sources_list(sources: list[Any]) -> list[str]:
    items: list[str] = []
    for src in sources:
        if isinstance(src, dict):
            name = src.get("source", "unknown")
            sens = src.get("sensitivity", "unknown")
            items.append(f"`{name}` ({sens})")
        else:
            items.append(f"`{src}`")
    return items


def _compute_pipeline_states(last_assistant_msg: dict[str, Any] | None) -> dict[str, str]:
    """Return status ('ran', 'blocked', or 'idle') for each step in PIPELINE_STEPS."""
    states = {step: "idle" for step in PIPELINE_STEPS}
    states["Login (JWT)"] = "ran"
    if not last_assistant_msg:
        return states

    route = str(last_assistant_msg.get("route") or "")
    action = str(last_assistant_msg.get("action") or "allowed")
    sources = last_assistant_msg.get("sources") or []
    used_sql = route.startswith("sql_") or any(
        isinstance(s, str) and s.startswith("sqlite:") for s in sources
    )

    if route == "input_guard_blocked":
        states["Input guard"] = "blocked"
        states["Audit"] = "ran"
        return states

    states["Input guard"] = "ran"
    if route == "rbac_refusal":
        states["Role filter"] = "blocked"
        states["Audit"] = "ran"
        return states

    states["Role filter"] = "ran"
    if not used_sql:
        states["PII masking"] = "ran"
        states["Local LLM"] = "ran"

    if route == "output_guard_blocked" or (action == "blocked" and route not in {"input_guard_blocked", "rbac_refusal"}):
        states["Output guard"] = "blocked"
    else:
        states["Output guard"] = "ran"

    states["Audit"] = "ran"
    return states


def _render_pipeline_strip(last_assistant_msg: dict[str, Any] | None) -> None:
    states = _compute_pipeline_states(last_assistant_msg)
    parts: list[str] = []
    for idx, step in enumerate(PIPELINE_STEPS):
        status = states[step]
        cls = "pipe-ran" if status == "ran" else ("pipe-blocked" if status == "blocked" else "pipe-idle")
        parts.append(f'<span class="pipe-step {cls}">{html.escape(step)}</span>')
        if idx < len(PIPELINE_STEPS) - 1:
            parts.append('<span class="pipe-arrow">&rsaquo;</span>')
    st.markdown(f'<div class="pipeline-strip">{"".join(parts)}</div>', unsafe_allow_html=True)


def _summarize_block_reason(reason: str | None) -> str:
    if not reason:
        return "Unspecified"
    lowered = reason.lower()
    if "prompt injection" in lowered:
        return "Prompt injection detected"
    if "output_guard" in lowered or "salary" in lowered and "output guardrail" in lowered:
        return "Output guard: salary/PII leak"
    if "salary" in lowered:
        return "RBAC: salary data restricted"
    if "team leave" in lowered:
        return "RBAC: team leave restricted"
    if "leave balance" in lowered:
        return "RBAC: cross-employee leave"
    if "performance" in lowered:
        return "RBAC: performance restricted"
    if "payroll policy" in lowered:
        return "RBAC: payroll policy restricted"
    if "sensitive pii" in lowered:
        return "RBAC: cross-employee PII"
    return reason[:42] + ("..." if len(reason) > 42 else "")


def render_login_page() -> None:
    _, center_col, _ = st.columns([1, 1.35, 1])
    with center_col:
        st.markdown(
            f"""
            <div class="login-brand">
                {LOGIN_SHIELD_SVG}
                <div class="login-title">PrivRAG-HR</div>
                <p class="login-subtitle">Privacy-preserving HR assistant</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        with st.form("login_form", clear_on_submit=False):
            username = st.text_input("Username", placeholder="Enter your username")
            password = st.text_input("Password", type="password", placeholder="Enter your password")
            submitted = st.form_submit_button("Login", width="stretch")

        if submitted:
            if not username.strip() or not password:
                st.error("Please enter both username and password.")
                return
            ok, payload = _api_login(username.strip(), password)
            if not ok:
                st.error(str(payload))
                return
            assert isinstance(payload, dict)
            st.session_state["jwt_token"] = payload["access_token"]
            st.session_state["user"] = payload["user"]
            st.session_state["messages"] = []
            st.session_state.pop("pending_prompt", None)
            st.rerun()


def render_top_bar() -> str:
    user = st.session_state["user"]
    role = str(user.get("role", "employee")).lower()
    display_name = str(user.get("name") or user.get("username", "User"))
    role_label, bg_color, text_color = ROLE_BADGE_STYLES.get(
        role, ("Employee", "rgba(59, 130, 246, 0.16)", "#60A5FA")
    )

    col_left, col_right, col_logout = st.columns([4.5, 4.5, 1.3])
    with col_left:
        st.markdown(
            f'<div class="topbar-left">{SHIELD_SVG}<span class="topbar-brand">PrivRAG-HR</span></div>',
            unsafe_allow_html=True,
        )
    with col_right:
        st.markdown(
            f"""
            <div class="topbar-right">
                <span class="topbar-user">{html.escape(display_name)}</span>
                <span class="role-badge" style="background:{bg_color}; color:{text_color}; border:1px solid {text_color}44;">
                    {html.escape(role_label)}
                </span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_logout:
        if st.button("Logout", key="logout_btn", width="stretch"):
            _clear_session()
            st.rerun()

    return role


def _submit_question(question: str) -> None:
    messages: list[dict[str, Any]] = st.session_state.setdefault("messages", [])
    messages.append({"role": "user", "content": question})

    with st.spinner("Checking permissions and searching documents..."):
        ok, result = _api_ask(question)

    if not ok:
        messages.append(
            {
                "role": "assistant",
                "content": str(result),
                "action": "blocked",
                "route": "input_guard_blocked",
                "block_reason": str(result),
                "sources": [],
                "pii_masked_count": 0,
                "latency_ms": None,
            }
        )
    else:
        assert isinstance(result, dict)
        masked_findings = result.get("output_guard_masked") or []
        messages.append(
            {
                "role": "assistant",
                "content": str(result.get("answer", "")),
                "action": result.get("action", "allowed"),
                "route": result.get("route"),
                "block_reason": result.get("block_reason"),
                "sources": result.get("sources", []),
                "pii_masked_count": len(masked_findings),
                "latency_ms": result.get("latency_ms"),
            }
        )


def _render_chat_message(msg: dict[str, Any], user_initials: str) -> None:
    if msg["role"] == "user":
        st.markdown(
            f"""
            <div class="chat-row chat-row-user">
                <div class="chat-bubble bubble-user">{_format_bubble_html(msg["content"])}</div>
                <div class="chat-avatar avatar-user">{html.escape(user_initials)}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        return

    is_blocked = msg.get("action") == "blocked" or msg.get("route") in {
        "input_guard_blocked",
        "output_guard_blocked",
        "rbac_refusal",
    }
    if is_blocked:
        reason_text = str(msg.get("block_reason") or msg.get("content") or "Request blocked by security policy.")
        st.markdown(
            f"""
            <div class="chat-row chat-row-assistant">
                <div class="chat-avatar avatar-assistant">&#128737;</div>
                <div class="blocked-card">
                    <div class="blocked-title">&#128274; Request Blocked</div>
                    <div class="blocked-reason">{html.escape(reason_text)}</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"""
            <div class="chat-row chat-row-assistant">
                <div class="chat-avatar avatar-assistant">&#128737;</div>
                <div class="chat-bubble bubble-assistant">{_format_bubble_html(msg["content"])}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with st.expander("Privacy report", expanded=False):
        decision_label = "Blocked" if is_blocked else "Allowed"
        route_label = _friendly_route_label(msg.get("route"))
        pii_count = int(msg.get("pii_masked_count") or 0)
        latency = msg.get("latency_ms")
        latency_str = f"{latency:.1f} ms" if isinstance(latency, (int, float)) else "—"
        cited = _format_sources_list(msg.get("sources") or [])
        sources_str = ", ".join(cited) if cited else "None"

        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(f"**Decision**<br>{decision_label}", unsafe_allow_html=True)
        c2.markdown(f"**Route**<br>{html.escape(route_label)}", unsafe_allow_html=True)
        c3.markdown(f"**PII masked**<br>{pii_count}", unsafe_allow_html=True)
        c4.markdown(f"**Latency**<br>{latency_str}", unsafe_allow_html=True)
        st.markdown(f"**Sources cited:** {sources_str}")


def render_chat_page(role: str) -> None:
    messages: list[dict[str, Any]] = st.session_state.setdefault("messages", [])
    last_assistant = next((m for m in reversed(messages) if m["role"] == "assistant"), None)
    _render_pipeline_strip(last_assistant)

    # 4 clickable example-question chips tailored to user's role
    chips = ROLE_EXAMPLE_CHIPS.get(role, ROLE_EXAMPLE_CHIPS["employee"])
    chip_cols = st.columns(4)
    for idx, (col, q_text) in enumerate(zip(chip_cols, chips)):
        with col:
            if st.button(q_text, key=f"chip_{role}_{idx}", width="stretch"):
                st.session_state["pending_prompt"] = q_text
                st.rerun()

    user = st.session_state.get("user", {})
    name_parts = str(user.get("name") or user.get("username") or "U").split()
    user_initials = "".join(part[0].upper() for part in name_parts[:2]) or "U"

    if not messages:
        st.caption("Ask an HR policy, leave, performance, or payroll question below, or click an example above.")
    else:
        for msg in messages:
            _render_chat_message(msg, user_initials=user_initials)

    pending = st.session_state.pop("pending_prompt", None)
    chat_prompt = st.chat_input("Ask an HR question...")
    prompt_to_run = pending or chat_prompt
    if prompt_to_run:
        _submit_question(prompt_to_run)
        st.rerun()


def _style_audit_rows(row: pd.Series) -> list[str]:
    action_val = str(row.get("action", "")).lower()
    if action_val == "blocked":
        return ["background-color: rgba(239, 68, 68, 0.14); color: #FECACA;" for _ in row]
    if action_val == "allowed":
        return ["background-color: rgba(16, 185, 129, 0.11); color: #D1FAE5;" for _ in row]
    return ["" for _ in row]


def render_audit_dashboard() -> None:
    user = st.session_state.get("user", {})
    if str(user.get("role", "")).lower() != "hr":
        st.error("Access denied: Audit Dashboard is restricted to HR personnel only.")
        return

    ok, payload = _api_fetch_audit(limit=500)
    if not ok:
        st.error(str(payload))
        return

    assert isinstance(payload, dict)
    logs: list[dict[str, Any]] = payload.get("logs", [])

    total_count = len(logs)
    allowed_count = sum(1 for row in logs if row.get("action") == "allowed")
    blocked_count = sum(1 for row in logs if row.get("action") == "blocked")
    latencies = [float(r["latency_ms"]) for r in logs if r.get("latency_ms") is not None]
    avg_latency = (sum(latencies) / len(latencies)) if latencies else 0.0

    # 4 metric cards
    m1, m2, m3, m4 = st.columns(4)
    cards = [
        (m1, "Total Requests", f"{total_count}", "#F8FAFC"),
        (m2, "Allowed", f"{allowed_count}", "#34D399"),
        (m3, "Blocked", f"{blocked_count}", "#F87171"),
        (m4, "Average Latency", f"{avg_latency:.1f} ms", "#5EEAD4"),
    ]
    for col, label, val, color in cards:
        with col:
            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-label">{html.escape(label)}</div>
                    <div class="metric-value" style="color:{color};">{html.escape(val)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("<div style='height:1rem;'></div>", unsafe_allow_html=True)

    # Charts row: Bar chart of block reasons + Line chart of requests over time
    c_left, c_right = st.columns(2)

    with c_left:
        st.markdown("#### Block Reasons")
        blocked_rows = [r for r in logs if r.get("action") == "blocked"]
        if blocked_rows:
            counts = Counter(_summarize_block_reason(r.get("block_reason")) for r in blocked_rows)
            reason_df = pd.DataFrame(
                [{"Reason": k, "Count": v} for k, v in counts.items()]
            )
            bar_chart = (
                alt.Chart(reason_df)
                .mark_bar(cornerRadiusTopRight=6, cornerRadiusBottomRight=6, color="#F87171")
                .encode(
                    x=alt.X("Count:Q", title="Blocked Requests"),
                    y=alt.Y("Reason:N", sort="-x", title=None),
                    tooltip=["Reason:N", "Count:Q"],
                )
                .properties(height=250, background="transparent")
                .configure_view(strokeWidth=0)
                .configure_axis(labelColor="#CBD5E1", titleColor="#94A3B8", gridColor="rgba(148,163,184,0.12)")
            )
            st.altair_chart(bar_chart, width="stretch")
        else:
            st.info("No blocked requests recorded yet.")

    with c_right:
        st.markdown("#### Requests Over Time")
        if logs:
            time_df = pd.DataFrame(logs)
            time_df["ts"] = pd.to_datetime(time_df["timestamp"], errors="coerce", utc=True)
            time_df = time_df.dropna(subset=["ts"])
            if not time_df.empty:
                span_hours = (time_df["ts"].max() - time_df["ts"].min()).total_seconds() / 3600.0
                freq = "1min" if span_hours <= 3 else ("1h" if span_hours <= 72 else "1D")
                time_df["bucket"] = time_df["ts"].dt.floor(freq)
                grouped = (
                    time_df.groupby(["bucket", "action"])
                    .size()
                    .reset_index(name="Requests")
                )
                line_chart = (
                    alt.Chart(grouped)
                    .mark_line(point=True, strokeWidth=2.5)
                    .encode(
                        x=alt.X("bucket:T", title="Time (UTC)"),
                        y=alt.Y("Requests:Q", title="Requests"),
                        color=alt.Color(
                            "action:N",
                            scale=alt.Scale(domain=["allowed", "blocked"], range=["#14B8A6", "#F87171"]),
                            legend=alt.Legend(title="Action", labelColor="#CBD5E1", titleColor="#94A3B8"),
                        ),
                        tooltip=["bucket:T", "action:N", "Requests:Q"],
                    )
                    .properties(height=250, background="transparent")
                    .configure_view(strokeWidth=0)
                    .configure_axis(labelColor="#CBD5E1", titleColor="#94A3B8", gridColor="rgba(148,163,184,0.12)")
                )
                st.altair_chart(line_chart, width="stretch")
            else:
                st.info("No valid timestamps available for time-series plot.")
        else:
            st.info("No audit entries recorded yet.")

    # Searchable, filterable log table
    st.markdown("#### Audit Log")
    f1, f2, f3, f4 = st.columns([2.5, 1.2, 1.2, 1])
    with f1:
        search_text = st.text_input("Search", placeholder="Search user, question, or block reason...", label_visibility="collapsed")
    with f2:
        action_filter = st.selectbox("Action", ["All", "allowed", "blocked"], label_visibility="collapsed")
    with f3:
        role_filter = st.selectbox("Role", ["All", "employee", "manager", "hr"], label_visibility="collapsed")
    with f4:
        if st.button("Refresh", width="stretch"):
            st.rerun()

    filtered = logs
    if action_filter != "All":
        filtered = [r for r in filtered if r.get("action") == action_filter]
    if role_filter != "All":
        filtered = [r for r in filtered if str(r.get("role", "")).lower() == role_filter]
    if search_text.strip():
        needle = search_text.strip().lower()
        filtered = [
            r
            for r in filtered
            if needle in str(r.get("user", "")).lower()
            or needle in str(r.get("question", "")).lower()
            or needle in str(r.get("block_reason", "")).lower()
        ]

    if filtered:
        df = pd.DataFrame(filtered)
        if "retrieved_chunk_ids" in df.columns:
            df["retrieved_chunk_ids"] = df["retrieved_chunk_ids"].apply(
                lambda x: ", ".join(x) if isinstance(x, list) else str(x)
            )
        cols = [
            c
            for c in [
                "timestamp",
                "user",
                "role",
                "action",
                "question",
                "block_reason",
                "retrieved_chunk_ids",
                "latency_ms",
            ]
            if c in df.columns
        ]
        df = df[cols]
        styled = df.style.apply(_style_audit_rows, axis=1)
        st.dataframe(styled, width="stretch", hide_index=True)
    else:
        st.info("No audit log entries match the current filters.")


def main() -> None:
    st.set_page_config(
        page_title="PrivRAG-HR",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed",
    )
    _inject_custom_css()

    if not st.session_state.get("jwt_token") or not st.session_state.get("user"):
        render_login_page()
        return

    role = render_top_bar()
    if role == "hr":
        tab_chat, tab_audit = st.tabs(["Chat", "Audit Dashboard"])
        with tab_chat:
            render_chat_page(role)
        with tab_audit:
            render_audit_dashboard()
    else:
        render_chat_page(role)


if __name__ == "__main__":
    main()
