"""Vistara Tech Solutions Pvt. Ltd. – Light-Themed Enterprise Knowledge Portal.

Complete enterprise portal featuring:
- Clean Light Theme (#F8FAFC background, #FFFFFF cards, #4F46E5 indigo primary)
- Sidebar navigation: Dashboard, AI Chat, Chat History, Employee Directory,
  Organizational Hierarchy, Departments, Projects, Profile, Settings
- Breadcrumbs, back navigation buttons, and active-page indicators
- Persistent SQLite Chat History + dedicated AI Chat workspace
- Safe Chat Lifecycle Management: confirmation dialog + cooperative backend
  cancellation (/ask/cancel/{request_id}) on navigation, new chat, logout, or
  browser refresh/close while generation is active
"""

from __future__ import annotations

import html
import json
import os
import re
from typing import Any

import altair as alt
import pandas as pd
import requests
import streamlit as st
import streamlit.components.v1 as components

API_BASE_URL = os.getenv("PRIVRAG_API_URL", "http://127.0.0.1:8000").rstrip("/")
REQUEST_TIMEOUT_SECONDS = 120
_HTTP = requests.Session()

NAV_PAGES: list[str] = [
    "Dashboard",
    "AI Chat",
    "Chat History",
    "Employee Directory",
    "Organizational Hierarchy",
    "Departments",
    "Projects",
    "Profile",
    "Settings",
]

POSITION_LEGEND: list[tuple[str, str]] = [
    ("CEO", "Chief Executive Officer"),
    ("CTO", "Chief Technology Officer"),
    ("COO", "Chief Operating Officer"),
    ("EVP", "Executive Vice President"),
    ("SVP", "Senior Vice President"),
    ("VP", "Vice President"),
    ("Dept Head", "Department Head"),
    ("EM", "Engineering Manager"),
    ("PM", "Project Manager"),
    ("TL", "Technical Lead"),
    ("Team Lead", "Squad Team Lead"),
    ("SSE", "Senior Software Engineer"),
    ("SE", "Software Engineer"),
    ("ASE", "Associate Software Engineer"),
    ("HRBP", "HR Business Partner"),
]

SHORT_ABBREV: dict[str, str] = {
    "CEO": "CEO",
    "CTO": "CTO",
    "COO": "COO",
    "EVP": "EVP",
    "SVP": "SVP",
    "VP": "VP",
    "Director": "Dir",
    "Department Head": "Dept Head",
    "Engineering Manager": "EM",
    "Security Engineering Manager": "Sec EM",
    "HR Manager": "HR Mgr",
    "Finance Manager": "Fin Mgr",
    "Project Manager": "PM",
    "Technical Lead": "TL",
    "Security Architect": "Sec Arch",
    "Team Lead": "Team Lead",
    "Senior Software Engineer": "SSE",
    "Senior Security Engineer": "Sr Sec Eng",
    "Software Engineer": "SE",
    "Security Engineer": "Sec Eng",
    "Associate Software Engineer": "ASE",
    "Security Analyst": "Sec Analyst",
    "HR Business Partner": "HRBP",
    "Talent Acquisition Specialist": "TA",
    "HR Operations Specialist": "HR Ops",
    "Senior Financial Analyst": "Sr Fin Analyst",
    "Payroll Specialist": "Payroll",
    "Accountant": "Acct",
    "Facilities & Admin Specialist": "Admin",
    "Intern": "Intern",
}

ROLE_EXAMPLE_CHIPS: dict[str, list[str]] = {
    "employee": [
        "Who is the CTO of Vistara Tech Solutions?",
        "Show the complete hierarchy of EMP102.",
        "What is my CTC?",
        "Who is leading Project VISTA-AI?",
    ],
    "team_lead": [
        "Who are my team members?",
        "Show my team leave balances",
        "Who does EMP102 report to?",
        "Who is leading Project VISTA-AI?",
    ],
    "technical_lead": [
        "Who are my team members?",
        "Which employees are assigned to my project?",
        "Who is leading Project VISTA-AI?",
        "What is the CTC of the Senior Software Engineers?",
    ],
    "project_manager": [
        "Which employees are assigned to my project?",
        "Who are my team members?",
        "Who is the highest authority responsible for Project CLOUDNEX?",
        "What is the CTC of the Senior Software Engineers?",
    ],
    "manager": [
        "Show my team leave balances",
        "Who are my team members?",
        "Show my department's reporting hierarchy.",
        "Who is the CTO of Vistara Tech Solutions?",
    ],
    "engineering_manager": [
        "Show my team leave balances",
        "Who are my team members?",
        "Show my department's reporting hierarchy.",
        "Who is the CTO of Vistara Tech Solutions?",
    ],
    "department_head": [
        "Show my department's reporting hierarchy.",
        "List employees in the AI department with their designations.",
        "Who are my team members?",
        "Who is leading Project VISTA-AI?",
    ],
    "hr": [
        "List employees in the AI department with their designations.",
        "What is the CTC of EMP105?",
        "What is the payroll cutoff date and CTC breakdown?",
        "Show my department's reporting hierarchy.",
    ],
    "finance": [
        "What is the CTC of EMP105?",
        "What is the payroll cutoff date and CTC breakdown?",
        "Give me an organization-wide project overview.",
        "What is my CTC?",
    ],
    "ceo": [
        "Give me an organization-wide project overview.",
        "List employees in the AI department with their designations.",
        "Who is the highest authority responsible for Project CLOUDNEX?",
        "What is the CTC of EMP105?",
    ],
    "cto": [
        "Give me an organization-wide project overview.",
        "List employees in the AI department with their designations.",
        "Who is the highest authority responsible for Project CLOUDNEX?",
        "What is the CTC of EMP105?",
    ],
}

ROLE_BADGE_STYLES: dict[str, tuple[str, str, str]] = {
    "employee": ("Employee", "#EFF6FF", "#2563EB"),
    "intern": ("Intern", "#F1F5F9", "#475569"),
    "team_lead": ("Team Lead", "#EFF6FF", "#1D4ED8"),
    "technical_lead": ("Tech Lead (TL)", "#F0F9FF", "#0284C7"),
    "project_manager": ("Project Mgr (PM)", "#F5F3FF", "#6D28D9"),
    "manager": ("Eng Manager (EM)", "#FFFBEB", "#D97706"),
    "engineering_manager": ("Eng Manager (EM)", "#FFFBEB", "#D97706"),
    "department_head": ("Dept Head", "#FEF3C7", "#B45309"),
    "director": ("Director", "#FDF4FF", "#A21CAF"),
    "vp": ("VP", "#FDF2F8", "#BE185D"),
    "hr": ("HR Admin", "#ECFDF5", "#059669"),
    "finance": ("Finance", "#ECFDF5", "#047857"),
    "cto": ("CTO", "#EEF2FF", "#4338CA"),
    "coo": ("COO", "#EEF2FF", "#4338CA"),
    "ceo": ("CEO", "#EEF2FF", "#3730A3"),
}


def _lucide(path_svg: str, size: int = 16, color: str = "currentColor") -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" '
        f'viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.8" '
        f'stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;">{path_svg}</svg>'
    )


ICONS = {
    "Dashboard": '<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>',
    "AI Chat": '<path d="m12 3-1.912 5.813a2 2 0 0 1-1.275 1.275L3 12l5.813 1.912a2 2 0 0 1 1.275 1.275L12 21l1.912-5.813a2 2 0 0 1 1.275-1.275L21 12l-5.813-1.912a2 2 0 0 1-1.275-1.275L12 3Z"/>',
    "Chat History": '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
    "Employee Directory": '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
    "Organizational Hierarchy": '<rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="17" width="6" height="5" rx="1"/><rect x="16" y="17" width="6" height="5" rx="1"/><path d="M12 7v5"/><path d="M5 17v-3a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v3"/>',
    "Departments": '<path d="M6 22V4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v18Z"/><path d="M10 6h4"/><path d="M10 10h4"/><path d="M10 14h4"/>',
    "Projects": '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
    "Profile": '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
    "Settings": '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
}

VISTARA_LOGO_SVG = (
    '<svg width="30" height="30" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">'
    '<rect x="1" y="1" width="30" height="30" rx="9" fill="#EEF2FF" stroke="#C7D2FE" stroke-width="1.4"/>'
    '<path d="M9.5 10.5L16 22L22.5 10.5" stroke="#4F46E5" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>'
    '<circle cx="16" cy="9" r="1.6" fill="#0EA5E9"/>'
    "</svg>"
)


def _inject_light_theme_css() -> None:
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@600;700&display=swap');

        html, body, .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
            background-color: #F8FAFC !important;
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
            color: #0F172A !important;
            max-width: 100% !important;
            overflow-x: hidden !important;
            box-sizing: border-box !important;
        }
        p, span, div, label, li, h1, h2, h3, h4 {
            color: #0F172A;
        }
        h1, h2, h3, h4 {
            font-family: 'Plus Jakarta Sans', 'Inter', sans-serif;
            letter-spacing: -0.02em;
            margin-top: 0 !important;
            margin-bottom: 0.2rem !important;
        }

        /* Keep Streamlit header transparent so native sidebar toggle stays accessible */
        #MainMenu, footer, [data-testid="stDeployButton"], .stAppDeployButton, [data-testid="stDecoration"], [data-testid="stStatusWidget"] {
            display: none !important;
        }
        header[data-testid="stHeader"] {
            background: transparent !important;
            height: 2.5rem !important;
            min-height: 2.5rem !important;
        }
        [data-testid="stSidebarCollapsedControl"] button,
        [data-testid="collapsedControl"] button,
        button[kind="headerNoPadding"] {
            background-color: #FFFFFF !important;
            color: #0F172A !important;
            border: 1px solid #E2E8F0 !important;
            border-radius: 8px !important;
        }

        section[data-testid="stSidebar"] {
            background-color: #FFFFFF !important;
            border-right: 1px solid #E2E8F0 !important;
        }
        section[data-testid="stSidebar"] > div:first-child {
            padding-top: 0.7rem !important;
        }

        .block-container {
            max-width: 100% !important;
            width: 100% !important;
            padding: 2.0rem 1.5rem 2rem 1.5rem !important;
            box-sizing: border-box !important;
            overflow-x: hidden !important;
        }

        [data-testid="stHorizontalBlock"], [data-testid="column"] {
            min-width: 0 !important;
            max-width: 100% !important;
        }

        div[data-testid="stForm"] {
            background: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 14px;
            padding: 1.65rem 1.65rem 1.3rem 1.65rem;
            box-shadow: 0 4px 20px rgba(15, 23, 42, 0.05);
        }

        div[data-baseweb="input"] > div,
        div[data-baseweb="select"] > div,
        [data-baseweb="menu"],
        [role="listbox"],
        [data-testid="stPopoverBody"],
        [data-baseweb="popover"] > div {
            background-color: #FFFFFF !important;
            border-color: #E2E8F0 !important;
            color: #0F172A !important;
        }

        [data-testid="stBottom"], [data-testid="stBottom"] > div {
            background-color: #F8FAFC !important;
            border-top: 1px solid #E2E8F0 !important;
        }
        [data-testid="stChatInput"], [data-testid="stChatInput"] > div, [data-testid="stChatInputTextArea"] {
            background-color: #FFFFFF !important;
            color: #0F172A !important;
            border-color: #E2E8F0 !important;
        }

        div[data-testid="stFormSubmitButton"] > button {
            background-color: #4F46E5 !important;
            color: #FFFFFF !important;
            border: none !important;
            border-radius: 10px !important;
            font-weight: 600 !important;
        }
        div[data-testid="stFormSubmitButton"] > button:hover {
            background-color: #4338CA !important;
        }

        div.stButton > button,
        div[data-testid="stPopover"] > button,
        button[data-testid="stBaseButton-secondary"] {
            background-color: #FFFFFF !important;
            color: #0F172A !important;
            border: 1px solid #E2E8F0 !important;
            border-radius: 10px !important;
            font-size: 0.81rem !important;
            font-weight: 500 !important;
            padding: 0.42rem 0.72rem !important;
            text-align: left !important;
            white-space: normal !important;
            height: auto !important;
            min-height: 2.1rem !important;
            line-height: 1.32 !important;
            word-break: break-word !important;
        }
        div.stButton > button:hover,
        div[data-testid="stPopover"] > button:hover,
        button[data-testid="stBaseButton-secondary"]:hover {
            border-color: #4F46E5 !important;
            background-color: #EEF2FF !important;
            color: #4F46E5 !important;
        }

        .nav-active-item {
            display: flex; align-items: center; gap: 0.55rem;
            padding: 0.48rem 0.72rem; border-radius: 10px;
            background-color: #EEF2FF; color: #4F46E5 !important;
            font-weight: 600; font-size: 0.85rem;
            border: 1px solid #C7D2FE; margin-bottom: 0.25rem;
        }
        .nav-active-item span { color: #4F46E5 !important; }

        .breadcrumb-bar {
            display: flex; align-items: center; flex-wrap: wrap; gap: 0.35rem;
            font-size: 0.78rem; color: #64748B; margin-bottom: 0.25rem;
        }
        .breadcrumb-curr { color: #4F46E5; font-weight: 600; }

        .legend-bar {
            background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 10px;
            padding: 0.5rem 0.85rem; margin-bottom: 0.75rem;
            display: flex; flex-wrap: wrap; align-items: center; gap: 0.4rem 0.8rem;
            font-size: 0.75rem; color: #64748B;
            max-width: 100%; box-sizing: border-box;
        }
        .legend-item { white-space: nowrap; color: #475569; }
        .legend-key {
            font-weight: 700; color: #4F46E5; background: #EEF2FF;
            padding: 0.08rem 0.36rem; border-radius: 5px; margin-right: 0.22rem;
        }

        .kpi-card, .surface-card {
            background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 12px;
            padding: 0.9rem 1.05rem;
            box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
            max-width: 100%; min-width: 0; box-sizing: border-box; overflow-wrap: anywhere;
        }
        .kpi-label {
            font-size: 0.72rem; font-weight: 600; text-transform: uppercase;
            letter-spacing: 0.04em; color: #64748B; margin-bottom: 0.18rem;
        }
        .kpi-value { font-size: 1.48rem; font-weight: 700; color: #0F172A; }
        .kpi-sub { font-size: 0.75rem; color: #64748B; margin-top: 0.15rem; }

        .chat-row { display: flex; align-items: flex-start; gap: 0.65rem; margin: 0.6rem 0 0.25rem 0; }
        .chat-row-user { justify-content: flex-end; }
        .chat-row-assistant { justify-content: flex-start; }
        .chat-avatar {
            width: 32px; height: 32px; border-radius: 9px;
            display: flex; align-items: center; justify-content: center;
            font-size: 0.74rem; font-weight: 700; flex-shrink: 0;
        }
        .avatar-user { background: #4F46E5; color: #FFFFFF !important; }
        .avatar-assistant { background: #EEF2FF; border: 1px solid #C7D2FE; color: #4F46E5; }
        .chat-bubble {
            max-width: min(82%, 100%); min-width: 0;
            padding: 0.8rem 1rem; border-radius: 12px;
            font-size: 0.9rem; line-height: 1.55;
            overflow-wrap: anywhere; word-break: break-word; box-sizing: border-box;
        }
        .bubble-user { background: #EEF2FF; border: 1px solid #C7D2FE; color: #0F172A; border-bottom-right-radius: 4px; }
        .bubble-assistant { background: #FFFFFF; border: 1px solid #E2E8F0; color: #0F172A; border-bottom-left-radius: 4px; }
        .blocked-card {
            max-width: min(82%, 100%); background: #FEF2F2;
            border: 1px solid #FECACA; border-radius: 12px;
            border-bottom-left-radius: 4px; padding: 0.8rem 1rem;
        }
        .blocked-title { font-weight: 700; font-size: 0.88rem; color: #B91C1C !important; margin-bottom: 0.18rem; }
        .blocked-reason { font-size: 0.86rem; color: #7F1D1D !important; line-height: 1.45; }

        .tag-pill {
            display: inline-block; background: #EEF2FF; border: 1px solid #C7D2FE;
            color: #4338CA !important; padding: 0.12rem 0.52rem; border-radius: 999px;
            font-size: 0.73rem; font-weight: 500; margin: 0.1rem 0.2rem 0.1rem 0;
        }
        .tag-sky {
            display: inline-block; background: #F0F9FF; border: 1px solid #BAE6FD;
            color: #0369A1 !important; padding: 0.12rem 0.52rem; border-radius: 999px;
            font-size: 0.73rem; font-weight: 500; margin: 0.1rem 0.2rem 0.1rem 0;
        }
        .ladder-node {
            background: #FFFFFF; border: 1px solid #E2E8F0; border-radius: 10px;
            padding: 0.52rem 0.85rem; margin-bottom: 0.28rem;
            display: flex; justify-content: space-between; align-items: center; gap: 0.5rem;
            font-size: 0.84rem;
        }
        .ladder-node-active { background: #EEF2FF; border-color: #818CF8; font-weight: 600; }
        .ladder-connector { color: #94A3B8; font-size: 0.78rem; margin: 0 0 0.25rem 1.05rem; }
        .chain-wrap { display: flex; flex-wrap: wrap; align-items: center; gap: 0.28rem; max-width: 100%; margin: 0.35rem 0 0.7rem 0; }
        .chain-step {
            display: inline-flex; align-items: center; background: #FFFFFF;
            border: 1px solid #E2E8F0; border-radius: 8px; padding: 0.26rem 0.52rem;
            font-size: 0.78rem; color: #0F172A;
        }
        .chain-arrow { color: #4F46E5; font-weight: 700; }

        iframe[height="0"] {
            display: none !important;
            border: none !important;
        }

        div[data-testid="stExpander"], div[data-testid="stExpander"] details, div[data-testid="stExpander"] summary {
            background: #FFFFFF !important; border-color: #E2E8F0 !important; color: #0F172A !important; border-radius: 10px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# API Helpers
# ---------------------------------------------------------------------------


def _auth_headers() -> dict[str, str]:
    token = st.session_state.get("jwt_token", "")
    return {"Authorization": f"Bearer {token}"} if token else {}


def _clear_session() -> None:
    for key in (
        "jwt_token",
        "user",
        "messages",
        "pending_prompt",
        "chat_session_id",
        "active_request_id",
        "active_question",
        "is_generating",
        "pending_nav_action",
        "selected_emp_id",
        "selected_dept_name",
        "selected_project_id",
        "org_selected_id",
        "active_page",
        "nav_history",
    ):
        st.session_state.pop(key, None)


def _api_get(path: str, params: dict[str, Any] | None = None, timeout: int = 15) -> tuple[bool, Any]:
    try:
        resp = _HTTP.get(f"{API_BASE_URL}{path}", headers=_auth_headers(), params=params, timeout=timeout)
    except requests.RequestException:
        return False, "Unable to reach the backend service."
    if resp.status_code == 401:
        _clear_session()
        return False, "Your session has expired. Please sign in again."
    if resp.status_code != 200:
        detail = (
            resp.json().get("detail", f"Request failed ({resp.status_code})")
            if resp.headers.get("content-type", "").startswith("application/json")
            else f"Request failed ({resp.status_code})"
        )
        return False, str(detail)
    return True, resp.json()


def _api_post(path: str, payload: dict[str, Any] | None = None, timeout: int = 15) -> tuple[bool, Any]:
    try:
        resp = _HTTP.post(f"{API_BASE_URL}{path}", headers=_auth_headers(), json=payload or {}, timeout=timeout)
    except requests.RequestException:
        return False, "Unable to reach the backend service."
    if resp.status_code == 401:
        _clear_session()
        return False, "Your session has expired. Please sign in again."
    if resp.status_code != 200:
        detail = (
            resp.json().get("detail", f"Request failed ({resp.status_code})")
            if resp.headers.get("content-type", "").startswith("application/json")
            else f"Request failed ({resp.status_code})"
        )
        return False, str(detail)
    return True, resp.json()


def _api_delete(path: str, timeout: int = 10) -> tuple[bool, Any]:
    try:
        resp = _HTTP.delete(f"{API_BASE_URL}{path}", headers=_auth_headers(), timeout=timeout)
    except requests.RequestException:
        return False, "Unable to reach the backend service."
    if resp.status_code != 200:
        return False, f"Delete failed ({resp.status_code})"
    return True, resp.json()


def _api_login(username: str, password: str) -> tuple[bool, dict[str, Any] | str]:
    try:
        resp = _HTTP.post(f"{API_BASE_URL}/login", json={"username": username, "password": password}, timeout=10)
    except requests.RequestException:
        return False, "Unable to reach the Vistara Enterprise RAG backend service."
    if resp.status_code != 200:
        if resp.headers.get("content-type", "").startswith("application/json"):
            return False, str(resp.json().get("detail", "Invalid credentials"))
        return False, "Invalid username or password."
    return True, resp.json()


def _api_get_health() -> str:
    return _cached_health()


@st.cache_data(ttl=20, show_spinner=False)
def _cached_health() -> str:
    try:
        resp = _HTTP.get(f"{API_BASE_URL}/health", timeout=5)
        if resp.status_code == 200:
            return str(resp.json().get("privacy_mode", "on"))
    except requests.RequestException:
        pass
    return "on"


@st.cache_data(ttl=120, show_spinner=False)
def _cached_static_get(path: str, jwt_token: str) -> tuple[bool, Any]:
    if not jwt_token:
        return False, "Authentication required."
    try:
        resp = _HTTP.get(f"{API_BASE_URL}{path}", headers={"Authorization": f"Bearer {jwt_token}"}, timeout=15)
    except requests.RequestException:
        return False, "Unable to reach the backend service."
    if resp.status_code != 200:
        return False, f"Request failed ({resp.status_code})"
    return True, resp.json()


# ---------------------------------------------------------------------------
# Navigation Stack, Breadcrumbs & Chat Lifecycle Guard
# ---------------------------------------------------------------------------


def _current_state_snapshot() -> dict[str, Any]:
    return {
        "page": st.session_state.get("active_page", "Dashboard"),
        "selected_emp_id": st.session_state.get("selected_emp_id"),
        "selected_dept_name": st.session_state.get("selected_dept_name"),
        "selected_project_id": st.session_state.get("selected_project_id"),
    }


def _apply_navigation(action: dict[str, Any]) -> None:
    kind = action.get("type")
    if kind == "logout":
        _clear_session()
        return

    if kind == "new_chat":
        st.session_state["messages"] = []
        st.session_state.pop("chat_session_id", None)
        st.session_state["active_page"] = "AI Chat"
        return

    if kind == "open_chat_session":
        sid = action.get("session_id")
        ok, data = _api_get(f"/api/chats/{sid}")
        if ok:
            st.session_state["chat_session_id"] = sid
            st.session_state["messages"] = data.get("messages", [])
        st.session_state["active_page"] = "AI Chat"
        return

    if kind == "back":
        history: list[dict[str, Any]] = st.session_state.get("nav_history", [])
        if history:
            prev = history.pop()
            st.session_state["active_page"] = prev.get("page", "Dashboard")
            st.session_state["selected_emp_id"] = prev.get("selected_emp_id")
            st.session_state["selected_dept_name"] = prev.get("selected_dept_name")
            st.session_state["selected_project_id"] = prev.get("selected_project_id")
        else:
            st.session_state["selected_emp_id"] = None
            st.session_state["selected_dept_name"] = None
            st.session_state["selected_project_id"] = None
        return

    if kind == "navigate":
        curr = _current_state_snapshot()
        target_page = action.get("target", "Dashboard")
        target_emp = action.get("selected_emp_id")
        target_dept = action.get("selected_dept_name")
        target_proj = action.get("selected_project_id")
        if (
            curr["page"] != target_page
            or curr["selected_emp_id"] != target_emp
            or curr["selected_dept_name"] != target_dept
            or curr["selected_project_id"] != target_proj
        ):
            history = st.session_state.setdefault("nav_history", [])
            history.append(curr)
            if len(history) > 25:
                history.pop(0)
        st.session_state["active_page"] = target_page
        st.session_state["selected_emp_id"] = target_emp
        st.session_state["selected_dept_name"] = target_dept
        st.session_state["selected_project_id"] = target_proj


def _request_navigation(action: dict[str, Any]) -> None:
    """Guard navigation / new chat / logout if a backend AI generation is currently active."""
    if st.session_state.get("is_generating") and st.session_state.get("active_request_id"):
        st.session_state["pending_nav_action"] = action
        return
    _apply_navigation(action)
    st.rerun()


def _cancel_active_backend_job() -> None:
    req_id = st.session_state.get("active_request_id")
    if req_id:
        _api_post(f"/ask/cancel/{req_id}")
    st.session_state["is_generating"] = False
    st.session_state.pop("active_request_id", None)
    st.session_state.pop("active_question", None)


@st.dialog("Active AI Generation in Progress")
def _render_leave_confirmation_dialog() -> None:
    q = st.session_state.get("active_question") or "your question"
    st.warning(
        f"An AI response is still being generated for:\n\n**\"{q}\"**\n\n"
        "Leaving this conversation or starting a new chat will cancel the ongoing backend request."
    )
    c_confirm, c_stay = st.columns(2)
    with c_confirm:
        if st.button("Cancel Request & Leave", key="confirm_cancel_nav", use_container_width=True):
            _cancel_active_backend_job()
            action = st.session_state.pop("pending_nav_action", None)
            if action:
                _apply_navigation(action)
            st.toast("Ongoing generation cancelled.")
            st.rerun()
    with c_stay:
        if st.button("Stay in Chat", key="stay_in_chat_btn", use_container_width=True):
            st.session_state.pop("pending_nav_action", None)
            st.rerun()


def _render_browser_unload_guard() -> None:
    """Attach native browser beforeunload confirmation & keepalive cancel while generating."""
    is_gen = bool(st.session_state.get("is_generating"))
    req_id = st.session_state.get("active_request_id") or ""
    token = st.session_state.get("jwt_token") or ""
    cancel_url = f"{API_BASE_URL}/ask/cancel/{req_id}" if req_id else ""

    components.html(
        f"""
        <script>
        (function() {{
            const win = window.parent;
            if (!win) return;
            const active = {json.dumps(is_gen)};
            const cancelUrl = {json.dumps(cancel_url)};
            const token = {json.dumps(token)};

            if (win.__vistaraUnloadHandler) {{
                win.removeEventListener("beforeunload", win.__vistaraUnloadHandler);
                win.__vistaraUnloadHandler = null;
            }}
            if (win.__vistaraPageHideHandler) {{
                win.removeEventListener("pagehide", win.__vistaraPageHideHandler);
                win.__vistaraPageHideHandler = null;
            }}

            if (active && cancelUrl) {{
                win.__vistaraUnloadHandler = function(e) {{
                    e.preventDefault();
                    e.returnValue = "An AI response is currently generating. Leaving will cancel the request.";
                    return e.returnValue;
                }};
                win.__vistaraPageHideHandler = function() {{
                    try {{
                        fetch(cancelUrl, {{
                            method: "POST",
                            keepalive: true,
                            headers: {{ "Authorization": "Bearer " + token }}
                        }});
                    }} catch (err) {{}}
                }};
                win.addEventListener("beforeunload", win.__vistaraUnloadHandler);
                win.addEventListener("pagehide", win.__vistaraPageHideHandler);
            }}
        }})();
        </script>
        """,
        height=0,
        width=0,
    )


# ---------------------------------------------------------------------------
# UI Chrome: Header, Breadcrumbs, Sidebar, Login
# ---------------------------------------------------------------------------


def _format_bubble_html(text: str) -> str:
    safe = html.escape(text)
    safe = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", safe)
    safe = re.sub(r"`([^`]+)`", r"<code>\1</code>", safe)
    return safe.replace("\n", "<br>")


def _friendly_route_label(route: str | None) -> str:
    mapping = {
        "rag_filtered": "Role-Filtered RAG",
        "sql_my_salary": "Own CTC / Payroll",
        "sql_salary": "Authorized Payroll Lookup",
        "sql_identity_hierarchy": "Reporting Chain Lookup",
        "sql_team_roster": "Team Roster Lookup",
        "sql_my_teammates": "Squad Teammates Lookup",
        "sql_my_project_team": "Project Assignments Lookup",
        "sql_department_roster": "Department Roster Lookup",
        "sql_department_hierarchy": "Department Hierarchy Lookup",
        "sql_org_project_overview": "Org Project Overview",
        "sql_my_leave": "Personal Leave Lookup",
        "sql_team_leave": "Team Leave Lookup",
        "sql_my_performance": "Performance Lookup",
        "input_guard_blocked": "Input Guardrail Blocked",
        "rbac_refusal": "RBAC Access Refusal",
        "output_guard_blocked": "Output Guardrail Blocked",
        "rag_baseline_unfiltered": "Baseline RAG (Unfiltered)",
    }
    return mapping.get(route or "", route or "Knowledge Pipeline")


def _render_position_legend() -> None:
    items_html = "".join(
        f'<span class="legend-item"><span class="legend-key">{html.escape(short)}</span>{html.escape(full)}</span>'
        for short, full in POSITION_LEGEND
    )
    st.markdown(f'<div class="legend-bar"><strong>Position Legend:</strong> {items_html}</div>', unsafe_allow_html=True)


def _render_copy_button(text: str, key_id: str) -> None:
    """Provide a clean native Streamlit copy-text toggle without raw HTML iframe artifacts."""
    if st.button("Copy / View Plain Text", key=f"copy_btn_{key_id}"):
        st.session_state[f"show_copy_{key_id}"] = not st.session_state.get(f"show_copy_{key_id}", False)
    if st.session_state.get(f"show_copy_{key_id}", False):
        st.code(text, language=None)


def render_login_page() -> None:
    st.markdown("<div style='height:1.5rem;'></div>", unsafe_allow_html=True)
    _, center_col, _ = st.columns([1, 1.2, 1])
    with center_col:
        st.markdown(
            f"""
            <div style="text-align:center;margin-bottom:1rem;">
                {VISTARA_LOGO_SVG}
                <h2 style="margin:0.5rem 0 0.2rem 0;">Vistara Tech Solutions</h2>
                <p style="font-size:0.9rem;color:#64748B;margin:0;">Enterprise Knowledge Portal &amp; AI Assistant</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
        with st.form("login_form", clear_on_submit=False):
            username = st.text_input("Username", placeholder="demo_employee")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Sign in", use_container_width=True)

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
            st.session_state["active_page"] = "Dashboard"
            st.session_state["nav_history"] = []
            st.session_state["is_generating"] = False
            st.rerun()

        st.caption(
            "Demo accounts: `demo_employee` (`Emp@1234`) · `demo_team_lead` (`Lead@1234`) · "
            "`demo_pm` (`Pm@1234`) · `demo_dept_head` (`Head@1234`) · `demo_hr` (`Hr@1234`) · `demo_ceo` (`Ceo@1234`)"
        )


def render_sidebar(role: str, current_privacy: str) -> str:
    current_page = st.session_state.get("active_page", "Dashboard")
    if current_page not in NAV_PAGES:
        current_page = "Dashboard"

    with st.sidebar:
        st.markdown(
            f"""
            <div style="display:flex;align-items:center;gap:0.6rem;padding-bottom:0.6rem;border-bottom:1px solid #E2E8F0;margin-bottom:0.6rem;">
                {VISTARA_LOGO_SVG}
                <div>
                    <div style="font-weight:700;font-size:0.95rem;">Vistara Tech Solutions</div>
                    <div style="font-size:0.72rem;color:#64748B;">Enterprise Knowledge Portal</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        for p in NAV_PAGES:
            icon_svg = _lucide(ICONS[p], size=15, color="#4F46E5" if p == current_page else "#64748B")
            if p == current_page:
                st.markdown(
                    f'<div class="nav-active-item">{icon_svg}<span>{html.escape(p)}</span></div>',
                    unsafe_allow_html=True,
                )
            else:
                if st.button(p, key=f"nav_{p}", use_container_width=True):
                    _request_navigation({"type": "navigate", "target": p})

        if role in {"hr", "ceo", "cto"}:
            st.divider()
            privacy_toggle = st.toggle(
                "Privacy Guardrails ON",
                value=(current_privacy == "on"),
                help="Admin control: toggle RBAC, PII masking, and input/output guardrails.",
            )
            desired_mode = "on" if privacy_toggle else "off"
            if desired_mode != current_privacy:
                ok, new_mode = _api_post("/privacy-mode", {"enabled": privacy_toggle})
                if ok:
                    _cached_health.clear()
                    st.toast(f"Privacy mode switched to {str(new_mode.get('privacy_mode', 'on')).upper()}")
                    st.rerun()

    return current_page


def render_header_with_breadcrumbs(active_page: str, subtitle: str) -> str:
    user = st.session_state["user"]
    role = str(user.get("role", "employee")).lower()
    display_name = str(user.get("name") or user.get("username", "User"))
    emp_id = str(user.get("emp_id", ""))
    dept = str(user.get("dept", ""))
    initials = "".join(p[0].upper() for p in display_name.split()[:2]) or "U"
    role_label, bg_color, text_color = ROLE_BADGE_STYLES.get(role, (role.title(), "#EFF6FF", "#2563EB"))

    crumbs = ["Home", active_page]
    if active_page == "Employee Directory" and st.session_state.get("selected_emp_id"):
        crumbs.append(str(st.session_state["selected_emp_id"]))
    elif active_page == "Departments" and st.session_state.get("selected_dept_name"):
        crumbs.append(str(st.session_state["selected_dept_name"]))
    elif active_page == "Projects" and st.session_state.get("selected_project_id"):
        crumbs.append(str(st.session_state["selected_project_id"]))

    crumb_html = " / ".join(
        f'<span class="breadcrumb-curr">{html.escape(c)}</span>' if i == len(crumbs) - 1 else html.escape(c)
        for i, c in enumerate(crumbs)
    )

    has_back = bool(
        st.session_state.get("nav_history")
        or st.session_state.get("selected_emp_id")
        or st.session_state.get("selected_dept_name")
        or st.session_state.get("selected_project_id")
    )

    c_back, c_title, c_prof = st.columns([0.9, 6.6, 1.5])
    with c_back:
        if has_back:
            if st.button("← Back", key="global_back_btn", use_container_width=True):
                _request_navigation({"type": "back"})
    with c_title:
        st.markdown(f'<div class="breadcrumb-bar">{crumb_html}</div>', unsafe_allow_html=True)
        st.markdown(f"### {html.escape(active_page)}")
        if subtitle:
            st.caption(subtitle)
    with c_prof:
        with st.popover(f"{initials} · Profile", use_container_width=True):
            st.markdown(f"**{display_name}** (`{emp_id}`)")
            st.markdown(
                f'<span class="tag-pill" style="background:{bg_color};color:{text_color} !important;">'
                f'{html.escape(role_label)}</span><br>'
                f'<span style="font-size:0.8rem;color:#64748B;">{html.escape(dept)}</span>',
                unsafe_allow_html=True,
            )
            st.divider()
            if st.button("My Profile", key="pop_profile", use_container_width=True):
                _request_navigation({"type": "navigate", "target": "Profile"})
            if st.button("Settings", key="pop_settings", use_container_width=True):
                _request_navigation({"type": "navigate", "target": "Settings"})
            if st.button("Sign out", key="pop_logout", use_container_width=True):
                _request_navigation({"type": "logout"})
    return role


# ---------------------------------------------------------------------------
# 1. Dashboard (Company Insights)
# ---------------------------------------------------------------------------


def render_dashboard() -> None:
    tok = str(st.session_state.get("jwt_token", ""))
    ok_comp, data = _cached_static_get("/api/company", tok)
    ok_dept, dept_res = _cached_static_get("/api/departments", tok)
    ok_proj, proj_res = _cached_static_get("/api/projects", tok)
    if not ok_comp:
        st.error(str(data))
        return

    projects = proj_res.get("projects", []) if ok_proj else []
    active_cnt = sum(1 for p in projects if "active" in str(p.get("status", "")).lower())

    top_l, top_r = st.columns([5.6, 1.6])
    with top_l:
        st.markdown(
            f"""
            <div class="surface-card" style="margin-bottom:0.8rem;">
                <strong>{html.escape(data.get('company_name', 'Vistara Tech Solutions Pvt. Ltd.'))}</strong> &middot;
                {html.escape(data.get('industry', ''))} &middot; HQ: {html.escape(data.get('headquarters', ''))}
            </div>
            """,
            unsafe_allow_html=True,
        )
    with top_r:
        if st.button("Open AI Chat", key="dash_open_chat", use_container_width=True):
            _request_navigation({"type": "navigate", "target": "AI Chat"})

    c1, c2, c3, c4 = st.columns(4)
    for col, label, val, sub, color in [
        (c1, "Total Employees", f"{data.get('total_employees', 0):,}", "15 hierarchy levels", "#4F46E5"),
        (c2, "Departments", f"{data.get('total_departments', 0)}", "Delivery & corporate", "#0EA5E9"),
        (c3, "Active Projects", f"{active_cnt} / {data.get('total_projects', 0)}", "Enterprise programs", "#8B5CF6"),
        (c4, "Office Hubs", f"{1 + len(data.get('other_offices', []))}", "Pan-India presence", "#059669"),
    ]:
        with col:
            st.markdown(
                f'<div class="kpi-card"><div class="kpi-label">{label}</div>'
                f'<div class="kpi-value" style="color:{color};">{val}</div>'
                f'<div class="kpi-sub">{sub}</div></div>',
                unsafe_allow_html=True,
            )

    st.markdown("<div style='height:0.75rem;'></div>", unsafe_allow_html=True)
    ch1, ch2 = st.columns([1.3, 1])
    with ch1:
        st.markdown("#### Department Distribution")
        if ok_dept:
            depts = [d for d in dept_res.get("departments", []) if d["dept_id"] != "DEPT-EXEC"]
            ddf = pd.DataFrame([{"Department": d["name"], "Employees": d["employee_count"]} for d in depts])
            chart = (
                alt.Chart(ddf)
                .mark_bar(cornerRadiusTopRight=5, cornerRadiusBottomRight=5, color="#4F46E5")
                .encode(x="Employees:Q", y=alt.Y("Department:N", sort="-x", title=None), tooltip=["Department:N", "Employees:Q"])
                .properties(height=240, background="#FFFFFF")
                .configure_view(strokeWidth=0)
                .configure_axis(labelColor="#334155", titleColor="#64748B", gridColor="#F1F5F9")
            )
            st.altair_chart(chart, use_container_width=True)
    with ch2:
        st.markdown("#### Office Hubs")
        locs = data.get("location_breakdown", [])
        if locs:
            ldf = pd.DataFrame(locs)
            lchart = (
                alt.Chart(ldf)
                .mark_bar(cornerRadiusTopRight=5, cornerRadiusBottomRight=5, color="#0EA5E9")
                .encode(x="count:Q", y=alt.Y("location:N", sort="-x", title=None), tooltip=["location:N", "count:Q"])
                .properties(height=240, background="#FFFFFF")
                .configure_view(strokeWidth=0)
                .configure_axis(labelColor="#334155", titleColor="#64748B", gridColor="#F1F5F9")
            )
            st.altair_chart(lchart, use_container_width=True)

    b1, b2 = st.columns([1.25, 1])
    with b1:
        st.markdown("#### Project Portfolio Overview")
        if projects:
            pdf = pd.DataFrame(
                [
                    {
                        "Project": p["project_id"],
                        "Client": p["client_name"],
                        "Status": p["status"],
                        "PM": p["project_manager"]["name"] if p.get("project_manager") else "—",
                    }
                    for p in projects
                ]
            )
            st.dataframe(pdf, use_container_width=True, hide_index=True)
    with b2:
        st.markdown("#### Executive Leadership & Offices")
        execs = data.get("executive_leadership", {})
        exec_lines = "".join(
            f"<div style='margin-bottom:0.3rem;'><strong>{r_title}:</strong> {info['name']} (<code>{info['emp_id']}</code>)</div>"
            for r_title, info in execs.items()
        )
        offices_str = ", ".join([data.get("headquarters", "Bengaluru")] + data.get("other_offices", []))
        st.markdown(
            f'<div class="surface-card">{exec_lines}<div style="margin-top:0.45rem;font-size:0.82rem;color:#64748B;"><strong>Offices:</strong> {html.escape(offices_str)}</div></div>',
            unsafe_allow_html=True,
        )


# ---------------------------------------------------------------------------
# 2. AI Chat (Dedicated Workspace + Cancellable Polling Fragment)
# ---------------------------------------------------------------------------


def _render_chat_message(msg: dict[str, Any], idx: int, user_initials: str) -> None:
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
    bot_icon = _lucide(ICONS["AI Chat"], size=16, color="#4F46E5")
    if is_blocked:
        reason_text = str(msg.get("block_reason") or msg.get("content") or "Request blocked by security policy.")
        st.markdown(
            f"""
            <div class="chat-row chat-row-assistant">
                <div class="chat-avatar avatar-assistant">{bot_icon}</div>
                <div class="blocked-card">
                    <div class="blocked-title">Access / Security Policy Refusal</div>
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
                <div class="chat-avatar avatar-assistant">{bot_icon}</div>
                <div class="chat-bubble bubble-assistant">{_format_bubble_html(msg["content"])}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        _render_copy_button(msg["content"], key_id=f"msg_{idx}")

    with st.expander("Citations & Access Report", expanded=False):
        decision_label = "Blocked" if is_blocked else "Allowed"
        route_label = _friendly_route_label(msg.get("route"))
        pii_count = int(msg.get("pii_masked_count") or 0)
        latency = msg.get("latency_ms")
        latency_str = f"{latency:.1f} ms" if isinstance(latency, (int, float)) else "—"

        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(f"**Decision:** {decision_label}")
        c2.markdown(f"**Route:** {route_label}")
        c3.markdown(f"**PII Masked:** {pii_count}")
        c4.markdown(f"**Latency:** {latency_str}")

        sources = msg.get("sources") or []
        if sources:
            src_tags = [
                f"`{s.get('source', 'unknown')}` ({s.get('sensitivity', 'internal')})" if isinstance(s, dict) else f"`{s}`"
                for s in sources
            ]
            st.markdown(f"**Sources:** {', '.join(src_tags)}")
        chunk_ids = msg.get("chunk_ids") or []
        if chunk_ids:
            st.markdown(f"**Chunks:** {', '.join(f'`{cid}`' for cid in chunk_ids[:6])}")


def _start_async_question(question: str) -> None:
    messages: list[dict[str, Any]] = st.session_state.setdefault("messages", [])
    messages.append({"role": "user", "content": question})

    sid = st.session_state.get("chat_session_id")
    ok, res = _api_post("/ask/start", {"question": question, "session_id": sid}, timeout=15)
    if not ok:
        messages.append(
            {
                "role": "assistant",
                "content": str(res),
                "action": "blocked",
                "route": "rag_error",
                "block_reason": str(res),
                "sources": [],
                "chunk_ids": [],
                "pii_masked_count": 0,
                "latency_ms": None,
            }
        )
        return

    st.session_state["chat_session_id"] = res.get("session_id")
    st.session_state["active_request_id"] = res.get("request_id")
    st.session_state["active_question"] = question
    st.session_state["is_generating"] = True


@st.fragment(run_every=1.5)
def _poll_active_generation() -> None:
    if not st.session_state.get("is_generating"):
        return

    req_id = st.session_state.get("active_request_id")
    if not req_id:
        st.session_state["is_generating"] = False
        st.rerun()
        return

    ok, status_data = _api_get(f"/ask/status/{req_id}", timeout=10)
    if not ok:
        st.session_state["is_generating"] = False
        st.session_state.pop("active_request_id", None)
        st.session_state.setdefault("messages", []).append(
            {"role": "assistant", "content": str(status_data), "action": "blocked", "block_reason": str(status_data), "sources": [], "chunk_ids": []}
        )
        st.rerun()
        return

    state = status_data.get("status")
    partial = status_data.get("partial_text") or ""

    if state == "running":
        bot_icon = _lucide(ICONS["AI Chat"], size=16, color="#4F46E5")
        live_body = _format_bubble_html(partial) if partial else "<em>Searching knowledge base &amp; generating response...</em>"
        st.markdown(
            f"""
            <div class="chat-row chat-row-assistant">
                <div class="chat-avatar avatar-assistant">{bot_icon}</div>
                <div class="chat-bubble bubble-assistant">{live_body}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Stop Generating", key="stop_gen_btn"):
            _cancel_active_backend_job()
            st.session_state.setdefault("messages", []).append(
                {
                    "role": "assistant",
                    "content": "Generation cancelled by user.",
                    "action": "blocked",
                    "route": "cancelled_by_user",
                    "block_reason": "Generation cancelled by user.",
                    "sources": [],
                    "chunk_ids": [],
                }
            )
            st.rerun()
        return

    # Completed / Cancelled / Error -> finalize into session messages and do full rerun
    st.session_state["is_generating"] = False
    st.session_state.pop("active_request_id", None)
    st.session_state.pop("active_question", None)

    if state == "completed" and status_data.get("result"):
        result = status_data["result"]
        masked = result.get("output_guard_masked") or []
        st.session_state.setdefault("messages", []).append(
            {
                "role": "assistant",
                "content": str(result.get("answer", "")),
                "action": result.get("action", "allowed"),
                "route": result.get("route"),
                "block_reason": result.get("block_reason"),
                "sources": result.get("sources", []),
                "chunk_ids": result.get("chunk_ids", []),
                "pii_masked_count": len(masked),
                "latency_ms": result.get("latency_ms"),
            }
        )
    elif state == "cancelled":
        st.session_state.setdefault("messages", []).append(
            {
                "role": "assistant",
                "content": "Generation cancelled by user.",
                "action": "blocked",
                "route": "cancelled_by_user",
                "block_reason": "Generation cancelled by user.",
                "sources": [],
                "chunk_ids": [],
            }
        )
    else:
        err = status_data.get("error") or "Unknown backend error."
        st.session_state.setdefault("messages", []).append(
            {
                "role": "assistant",
                "content": err,
                "action": "blocked",
                "route": "rag_error",
                "block_reason": err,
                "sources": [],
                "chunk_ids": [],
            }
        )
    st.rerun()


def render_ai_chat_page(role: str) -> None:
    messages: list[dict[str, Any]] = st.session_state.setdefault("messages", [])

    chips = ROLE_EXAMPLE_CHIPS.get(role, ROLE_EXAMPLE_CHIPS["employee"])
    c_cols = st.columns([1.8, 1.8, 1.8, 1.8, 1.1])
    for idx, (col, q_text) in enumerate(zip(c_cols[:4], chips)):
        with col:
            if st.button(q_text, key=f"chip_{role}_{idx}", use_container_width=True):
                if st.session_state.get("is_generating"):
                    st.toast("Wait for or cancel the current generation first.")
                else:
                    _start_async_question(q_text)
                    st.rerun()
    with c_cols[4]:
        if st.button("New Chat", key="new_chat_btn", use_container_width=True):
            _request_navigation({"type": "new_chat"})

    user = st.session_state.get("user", {})
    name_parts = str(user.get("name") or user.get("username") or "U").split()
    user_initials = "".join(part[0].upper() for part in name_parts[:2]) or "U"

    if not messages and not st.session_state.get("is_generating"):
        st.info("Start a conversation by typing below or choosing a suggested enterprise query above.")

    for idx, msg in enumerate(messages):
        _render_chat_message(msg, idx=idx, user_initials=user_initials)

    if st.session_state.get("is_generating"):
        _poll_active_generation()

    chat_prompt = st.chat_input(
        "Ask Vistara AI a question...",
        disabled=bool(st.session_state.get("is_generating")),
    )
    if chat_prompt and not st.session_state.get("is_generating"):
        _start_async_question(chat_prompt)
        st.rerun()


# ---------------------------------------------------------------------------
# 3. Chat History
# ---------------------------------------------------------------------------


def render_chat_history_page() -> None:
    h_l, h_r = st.columns([5.5, 1.5])
    with h_l:
        search = st.text_input("Search conversations", placeholder="Filter chat history by title or content...")
    with h_r:
        st.markdown("<div style='height:1.7rem;'></div>", unsafe_allow_html=True)
        if st.button("+ New Chat", key="hist_new_chat", use_container_width=True):
            _request_navigation({"type": "new_chat"})

    ok, res = _api_get("/api/chats")
    if not ok:
        st.error(str(res))
        return

    sessions = res.get("sessions", [])
    if search.strip():
        needle = search.strip().lower()
        sessions = [
            s
            for s in sessions
            if needle in str(s.get("title", "")).lower() or needle in str(s.get("last_message", "")).lower()
        ]

    if not sessions:
        st.info("No saved conversations yet. Start a conversation in AI Chat to save history automatically.")
        return

    for s in sessions:
        sid = s["id"]
        c1, c2, c3 = st.columns([5.2, 1.2, 1.0])
        with c1:
            preview = str(s.get("last_message") or "")[:110]
            st.markdown(
                f"""
                <div class="surface-card" style="margin-bottom:0.45rem;">
                    <div style="font-weight:600;font-size:0.94rem;">{html.escape(str(s.get('title', 'Conversation')))}</div>
                    <div style="font-size:0.78rem;color:#64748B;margin-top:0.15rem;">
                        {s.get('message_count', 0)} messages &middot; Updated {html.escape(str(s.get('updated_at', ''))[:19].replace('T', ' '))} UTC
                    </div>
                    <div style="font-size:0.82rem;color:#334155;margin-top:0.25rem;">{html.escape(preview)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        with c2:
            if st.button("Open", key=f"open_chat_{sid}", use_container_width=True):
                _request_navigation({"type": "open_chat_session", "session_id": sid})
        with c3:
            if st.button("Delete", key=f"del_chat_{sid}", use_container_width=True):
                ok_d, _ = _api_delete(f"/api/chats/{sid}")
                if ok_d:
                    if st.session_state.get("chat_session_id") == sid:
                        st.session_state["messages"] = []
                        st.session_state.pop("chat_session_id", None)
                    st.toast("Conversation deleted.")
                    st.rerun()


# ---------------------------------------------------------------------------
# 4. Employee Directory
# ---------------------------------------------------------------------------


def _render_employee_detail_view(emp_id: str) -> None:
    ok, detail = _api_get(f"/api/employees/{emp_id}")
    if not ok:
        st.error(str(detail))
        return

    abbr = SHORT_ABBREV.get(detail["designation"], detail["designation"])
    ctc_display = f"{detail['ctc_lpa']} LPA" if detail.get("ctc_lpa") is not None else "Restricted (Self / HR only)"
    email_display = detail.get("email") or "Restricted"

    st.markdown(
        f"""
        <div class="surface-card" style="margin:0.5rem 0;">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:0.6rem;">
                <div>
                    <div style="font-size:1.15rem;font-weight:700;">
                        {html.escape(detail['name'])} <span style="color:#64748B;font-weight:500;">({html.escape(detail['emp_id'])})</span>
                    </div>
                    <div style="margin-top:0.25rem;">
                        <span class="tag-pill">{html.escape(detail['designation'])} ({html.escape(abbr)})</span>
                        <span class="tag-sky">{html.escape(detail['department'])}</span>
                        <span class="tag-sky">{html.escape(detail['office_location'])}</span>
                    </div>
                </div>
                <div style="text-align:right;">
                    <div style="font-size:1.05rem;font-weight:700;color:#4F46E5;">{html.escape(ctc_display)}</div>
                    <div style="font-size:0.78rem;color:#64748B;">{detail['experience_years']} yrs exp &middot; Joined {detail['joining_date']}</div>
                </div>
            </div>
            <div style="margin-top:0.55rem;font-size:0.83rem;">
                <strong>Email:</strong> <code>{html.escape(email_display)}</code> &nbsp;|&nbsp;
                <strong>Immediate Manager:</strong> {html.escape(str(detail.get('reporting_manager_name') or 'Board of Directors'))}
                ({html.escape(str(detail.get('reporting_manager_id') or 'N/A'))}) &nbsp;|&nbsp;
                <strong>Dept Head:</strong> {html.escape(str(detail.get('department_head_name') or 'CEO'))}
                ({html.escape(str(detail.get('department_head_id') or 'EMP001'))})
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("**Reporting Chain (Employee &rarr; CEO)**")
    chain_nodes = [f"{detail['emp_id']} {detail['name']} ({abbr})"] + [
        f"{a['emp_id']} {a['name']} ({SHORT_ABBREV.get(a['designation'], a['designation'])})"
        for a in detail.get("higher_authorities", [])
    ]
    st.markdown(
        '<div class="chain-wrap">'
        + ' <span class="chain-arrow">&rarr;</span> '.join(f'<span class="chain-step">{html.escape(n)}</span>' for n in chain_nodes)
        + "</div>",
        unsafe_allow_html=True,
    )

    c_l, c_r = st.columns(2)
    with c_l:
        st.markdown("**Assigned Projects**")
        pas = detail.get("project_assignments", [])
        if pas:
            for pa in pas:
                if st.button(f"{pa['project_id']} — {pa['project_role']}", key=f"emp_proj_{pa['project_id']}"):
                    _request_navigation({"type": "navigate", "target": "Projects", "selected_project_id": pa["project_id"]})
        else:
            st.write(", ".join(detail.get("current_projects", [])) or "None")
    with c_r:
        drs = detail.get("direct_reports", [])
        st.markdown(f"**Direct Reports ({len(drs)})**")
        if drs:
            for dr in drs[:10]:
                if st.button(f"{dr['emp_id']} · {dr['name']} ({dr['designation']})", key=f"emp_dr_{dr['emp_id']}", use_container_width=True):
                    _request_navigation({"type": "navigate", "target": "Employee Directory", "selected_emp_id": dr["emp_id"]})
        else:
            st.caption("Individual contributor (no direct reports).")


def render_employee_directory_page() -> None:
    _render_position_legend()
    selected_id = st.session_state.get("selected_emp_id")
    if selected_id:
        _render_employee_detail_view(selected_id)
        return

    f1, f2, f3, f4 = st.columns([2.2, 1.4, 1.4, 1.1])
    with f1:
        search = st.text_input("Search", placeholder="Search ID (e.g. EMP102), name, or project...")

    ok_init, init_data = _api_get("/api/employees", params={"limit": 1})
    opts = init_data.get("filter_options", {}) if ok_init else {}

    with f2:
        dept = st.selectbox("Department", ["All"] + opts.get("departments", []))
    with f3:
        desig = st.selectbox("Designation", ["All"] + opts.get("designations", []))
    with f4:
        loc = st.selectbox("Location", ["All"] + opts.get("locations", []))

    ok, res = _api_get(
        "/api/employees",
        params={"search": search, "department": dept, "designation": desig, "location": loc, "limit": 200},
    )
    if not ok:
        st.error(str(res))
        return

    employees = res.get("employees", [])
    st.caption(f"Showing {len(employees)} of {res.get('total', 0)} employees. Click any row or use View Profile below.")
    if not employees:
        st.info("No employees match the current filters.")
        return

    df = pd.DataFrame(employees)
    df["Projects"] = df["current_projects"].apply(lambda x: ", ".join(x) if isinstance(x, list) else str(x))
    df["CTC"] = df["ctc_lpa"].apply(lambda v: f"{v} LPA" if pd.notna(v) else "Restricted")
    df["Reporting Manager"] = df.apply(
        lambda r: f"{r['reporting_manager_name']} ({r['reporting_manager_id']})" if r.get("reporting_manager_id") else "Board of Directors",
        axis=1,
    )
    display_df = df[
        ["emp_id", "name", "designation", "department", "experience_years", "CTC", "Reporting Manager", "Projects", "office_location"]
    ].rename(
        columns={
            "emp_id": "ID",
            "name": "Name",
            "designation": "Designation",
            "department": "Department",
            "experience_years": "Exp (yrs)",
            "office_location": "Location",
        }
    )

    event = st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True,
        on_select="rerun",
        selection_mode="single-row",
        height=310,
    )
    selected_rows = event.selection.rows if hasattr(event, "selection") else []
    if selected_rows:
        chosen = employees[selected_rows[0]]["emp_id"]
        _request_navigation({"type": "navigate", "target": "Employee Directory", "selected_emp_id": chosen})

    c_pick, c_btn = st.columns([4.5, 1.3])
    with c_pick:
        picked = st.selectbox("Select Employee", [f"{e['emp_id']} — {e['name']} ({e['designation']})" for e in employees])
    with c_btn:
        st.markdown("<div style='height:1.7rem;'></div>", unsafe_allow_html=True)
        if st.button("View Profile", key="dir_view_profile", use_container_width=True):
            _request_navigation({"type": "navigate", "target": "Employee Directory", "selected_emp_id": picked.split(" — ")[0].strip()})


# ---------------------------------------------------------------------------
# 5. Organizational Hierarchy
# ---------------------------------------------------------------------------


def _flatten_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    for n in nodes:
        flat.append(n)
        flat.extend(_flatten_nodes(n.get("children", [])))
    return flat


def render_hierarchy_page() -> None:
    _render_position_legend()

    tok = str(st.session_state.get("jwt_token", ""))
    ok_d, d_res = _cached_static_get("/api/departments", tok)
    dept_names = ["All"] + [d["name"] for d in d_res.get("departments", [])] if ok_d else ["All"]

    c_dept, c_emp = st.columns([1.2, 2.2])
    with c_dept:
        dept_filter = st.selectbox("Department", dept_names, key="org_dept_filter")

    ok, h_data = _api_get("/api/hierarchy", params={"department": dept_filter})
    if not ok:
        st.error(str(h_data))
        return

    flat_nodes = _flatten_nodes(h_data.get("tree", []))
    if not flat_nodes:
        st.info("No hierarchy records available.")
        return

    with c_emp:
        node_labels = [
            f"{n['emp_id']} — {n['name']} ({SHORT_ABBREV.get(n['designation'], n['designation'])}, {n['department']})"
            for n in flat_nodes
        ]
        default_emp = st.session_state.get("org_selected_id", "EMP102")
        default_idx = next((i for i, n in enumerate(flat_nodes) if n["emp_id"] == default_emp), 0)
        selected_label = st.selectbox("Select Employee", node_labels, index=default_idx)
        selected_id = selected_label.split(" — ")[0].strip()
        st.session_state["org_selected_id"] = selected_id

    ok_emp, emp = _api_get(f"/api/employees/{selected_id}")
    if not ok_emp:
        st.error(str(emp))
        return

    col_ladder, col_reports = st.columns([1.15, 1.25])
    with col_ladder:
        st.markdown("#### Reporting Ladder (CEO Down)")
        top_down = list(reversed(emp.get("higher_authorities", []))) + [
            {"emp_id": emp["emp_id"], "name": emp["name"], "designation": emp["designation"], "department": emp["department"]}
        ]
        for idx, step in enumerate(top_down):
            is_sel = step["emp_id"] == emp["emp_id"]
            abbr = SHORT_ABBREV.get(step["designation"], step["designation"])
            cls = "ladder-node ladder-node-active" if is_sel else "ladder-node"
            st.markdown(
                f"""
                <div class="{cls}">
                    <div>
                        <span class="legend-key">{html.escape(abbr)}</span>
                        <strong>{html.escape(step['name'])}</strong>
                        <span style="color:#64748B;">({html.escape(step['emp_id'])})</span>
                    </div>
                    <span style="font-size:0.75rem;color:#64748B;">{html.escape(step['designation'])}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if idx < len(top_down) - 1:
                st.markdown('<div class="ladder-connector">&darr;</div>', unsafe_allow_html=True)

    with col_reports:
        st.markdown("#### Position Details & Direct Reports")
        imm_name = emp.get("reporting_manager_name") or "Board of Directors"
        imm_id = emp.get("reporting_manager_id") or "N/A"
        imm_desig = emp.get("reporting_manager_designation") or "Board"
        st.markdown(
            f"""
            <div class="surface-card" style="margin-bottom:0.7rem;">
                <div style="font-size:1.05rem;font-weight:700;">{html.escape(emp['name'])} ({html.escape(emp['emp_id'])})</div>
                <div style="margin:0.3rem 0;">
                    <span class="tag-pill">{html.escape(emp['designation'])} ({html.escape(SHORT_ABBREV.get(emp['designation'], emp['designation']))})</span>
                    <span class="tag-sky">{html.escape(emp['department'])}</span>
                </div>
                <div style="font-size:0.83rem;line-height:1.5;">
                    <strong>Immediate Manager:</strong> {html.escape(imm_name)} ({html.escape(imm_id)}, {html.escape(imm_desig)})<br>
                    <strong>Department Head:</strong> {html.escape(str(emp.get('department_head_name') or 'CEO'))} ({html.escape(str(emp.get('department_head_id') or 'EMP001'))})<br>
                    <strong>Office:</strong> {html.escape(emp['office_location'])}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        btn_c1, btn_c2 = st.columns(2)
        with btn_c1:
            if emp.get("reporting_manager_id"):
                if st.button(f"Go Up to Manager ({emp['reporting_manager_id']})", key="jump_mgr", use_container_width=True):
                    st.session_state["org_selected_id"] = emp["reporting_manager_id"]
                    st.rerun()
        with btn_c2:
            if st.button(f"Open Full Profile ({emp['emp_id']})", key="org_open_prof", use_container_width=True):
                _request_navigation({"type": "navigate", "target": "Employee Directory", "selected_emp_id": emp["emp_id"]})

        drs = emp.get("direct_reports", [])
        st.markdown(f"**Direct Reports ({len(drs)})**")
        if drs:
            for dr in drs[:12]:
                dr_abbr = SHORT_ABBREV.get(dr["designation"], dr["designation"])
                if st.button(f"{dr['emp_id']} · {dr['name']} — {dr['designation']} ({dr_abbr})", key=f"drill_{dr['emp_id']}", use_container_width=True):
                    st.session_state["org_selected_id"] = dr["emp_id"]
                    st.rerun()
        else:
            st.caption("No direct reports (individual contributor).")


# ---------------------------------------------------------------------------
# 6. Departments & 7. Projects
# ---------------------------------------------------------------------------


def render_departments_page() -> None:
    ok, res = _cached_static_get("/api/departments", str(st.session_state.get("jwt_token", "")))
    if not ok:
        st.error(str(res))
        return
    depts = res.get("departments", [])
    selected_dept = st.session_state.get("selected_dept_name")

    if selected_dept:
        d = next((item for item in depts if item["name"] == selected_dept), None)
        if not d:
            st.error("Department not found.")
            return
        st.markdown(
            f"""
            <div class="surface-card" style="margin-bottom:0.75rem;">
                <div style="font-size:1.12rem;font-weight:700;">{html.escape(d['name'])} ({html.escape(d['dept_id'])})</div>
                <div style="font-size:0.86rem;color:#64748B;margin:0.25rem 0 0.45rem 0;">{html.escape(d['responsibilities'])}</div>
                <span class="tag-pill">Head: {html.escape(str(d['head_name']))} ({html.escape(str(d['head_id']))})</span>
                <span class="tag-sky">{d['employee_count']} Employees</span>
                <span class="tag-sky">Reports to {html.escape(d['reports_to_exec'])}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        c_l, c_r = st.columns(2)
        with c_l:
            st.markdown("**By Office Location**")
            st.dataframe(pd.DataFrame([{"Location": k, "Employees": v} for k, v in d.get("location_breakdown", {}).items()]), use_container_width=True, hide_index=True)
        with c_r:
            st.markdown("**By Designation**")
            st.dataframe(pd.DataFrame([{"Designation": k, "Employees": v} for k, v in d.get("designation_breakdown", {}).items()]), use_container_width=True, hide_index=True)
        return

    table_rows = [
        {
            "ID": d["dept_id"],
            "Department": d["name"],
            "Department Head": f"{d['head_name']} ({d['head_id']})",
            "Reports To": d["reports_to_exec"],
            "Employees": d["employee_count"],
            "Projects": ", ".join(d.get("associated_projects", [])),
        }
        for d in depts
    ]
    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

    c_sel, c_btn = st.columns([4.5, 1.3])
    with c_sel:
        chosen = st.selectbox("Select Department", [d["name"] for d in depts])
    with c_btn:
        st.markdown("<div style='height:1.7rem;'></div>", unsafe_allow_html=True)
        if st.button("View Department", key="dept_view_btn", use_container_width=True):
            _request_navigation({"type": "navigate", "target": "Departments", "selected_dept_name": chosen})


def render_projects_page() -> None:
    _render_position_legend()
    ok, res = _cached_static_get("/api/projects", str(st.session_state.get("jwt_token", "")))
    if not ok:
        st.error(str(res))
        return
    projects = res.get("projects", [])
    selected_pid = st.session_state.get("selected_project_id")

    if selected_pid:
        proj = next((p for p in projects if p["project_id"] == selected_pid), None)
        if not proj:
            st.error("Project not found.")
            return
        st.markdown(
            f"""
            <div class="surface-card" style="margin-bottom:0.65rem;">
                <div style="font-size:1.12rem;font-weight:700;">{html.escape(proj['name'])}</div>
                <div style="font-size:0.86rem;color:#64748B;margin:0.25rem 0 0.45rem 0;">{html.escape(proj['description'])}</div>
                <span class="tag-pill">{html.escape(proj['status'])}</span>
                <span class="tag-sky">Client: {html.escape(proj['client_name'])}</span>
                <span class="tag-sky">{html.escape(proj['start_date'])} &rarr; {html.escape(proj['end_date'])}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        tech_html = "".join(f'<span class="tag-pill">{html.escape(t)}</span>' for t in proj.get("technology_stack", []))
        st.markdown(f"**Tech Stack:** {tech_html}", unsafe_allow_html=True)
        st.markdown(f"**Dependencies:** {', '.join(proj.get('dependencies', [])) or 'None'}")

        ha = proj.get("highest_authority", {})
        pm, tl, lead = proj["project_manager"], proj["technical_lead"], proj["team_lead"]
        dh, cto = ha.get("department_head"), ha.get("cto")
        l1, l2, l3, l4 = st.columns(4)
        for col, title, person_text in [
            (l1, "Project Manager (PM)", f"{pm['name']} ({pm['emp_id']})"),
            (l2, "Technical Lead (TL)", f"{tl['name']} ({tl['emp_id']})"),
            (l3, "Team Lead", f"{lead['name']} ({lead['emp_id']})"),
            (l4, "Highest Authority", f"{dh['name']} ({dh['designation']}) -> CTO {cto['name']}"),
        ]:
            with col:
                st.markdown(
                    f'<div class="kpi-card"><div class="kpi-label">{title}</div>'
                    f'<div style="font-size:0.85rem;font-weight:600;">{html.escape(person_text)}</div></div>',
                    unsafe_allow_html=True,
                )

        st.markdown(f"#### Team Structure ({proj['member_count']} members)")
        members_df = pd.DataFrame(proj.get("team_members", []))[
            ["emp_id", "name", "designation", "department", "project_role", "project_lead_name", "reporting_manager_name", "responsibility"]
        ]
        members_df.columns = ["ID", "Name", "Designation", "Department", "Project Role", "Project Lead", "Org Manager", "Responsibility"]
        st.dataframe(members_df, use_container_width=True, hide_index=True)
        return

    summary_rows = [
        {
            "ID": p["project_id"],
            "Name": p["name"],
            "Client": p["client_name"],
            "Status": p["status"],
            "PM": p["project_manager"]["name"] if p.get("project_manager") else "—",
            "TL": p["technical_lead"]["name"] if p.get("technical_lead") else "—",
            "Team Lead": p["team_lead"]["name"] if p.get("team_lead") else "—",
            "Members": p["member_count"],
        }
        for p in projects
    ]
    st.dataframe(pd.DataFrame(summary_rows), use_container_width=True, hide_index=True)

    c_sel, c_btn = st.columns([4.5, 1.3])
    with c_sel:
        selected_lbl = st.selectbox("Select Project", [f"{p['project_id']} — {p['name']}" for p in projects])
    with c_btn:
        st.markdown("<div style='height:1.7rem;'></div>", unsafe_allow_html=True)
        if st.button("View Project", key="proj_view_btn", use_container_width=True):
            _request_navigation({"type": "navigate", "target": "Projects", "selected_project_id": selected_lbl.split(" — ")[0].strip()})


# ---------------------------------------------------------------------------
# 8. Profile & 9. Settings
# ---------------------------------------------------------------------------


def _render_permissions_table(perms: dict[str, Any]) -> None:
    rows = [
        {"Permission": "Scope", "Access": str(perms.get("scope", "self")).replace("_", " ").title()},
        {"Permission": "View Own CTC", "Access": "Allowed" if perms.get("can_view_own_compensation") else "Denied"},
        {"Permission": "View Colleagues' CTC", "Access": "Allowed" if perms.get("can_view_others_compensation") else "Restricted"},
        {"Permission": "Leave Balances", "Access": str(perms.get("can_view_leave_balances", "self")).title()},
        {"Permission": "Performance Reviews", "Access": str(perms.get("can_view_performance", "self")).title()},
        {"Permission": "Team Members", "Access": "Allowed" if perms.get("can_view_team_members") else "Self / Peers Only"},
        {"Permission": "Project Assignments", "Access": str(perms.get("can_view_project_assignments", "assigned_projects")).replace("_", " ").title()},
        {"Permission": "Department Hierarchy", "Access": str(perms.get("can_view_department_hierarchy", "own_chain")).replace("_", " ").title()},
        {"Permission": "Department Roster", "Access": "Allowed" if perms.get("can_view_department_roster") else "Restricted"},
        {"Permission": "Org-Wide Overview", "Access": "Allowed" if perms.get("can_view_org_overview") else "Restricted"},
        {"Permission": "RAG Document Sensitivities", "Access": ", ".join(perms.get("allowed_rag_sensitivities", []))},
        {"Permission": "Security Audit Logs", "Access": "Allowed" if perms.get("can_view_audit_logs") else "HR Only"},
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def render_profile_page() -> None:
    ok, data = _api_get("/api/profile")
    if not ok:
        st.error(str(data))
        return

    emp = data.get("employee", {})
    rbac = data.get("rbac", {})
    leave = data.get("leave_balance") or {}
    perf = data.get("performance") or []

    c1, c2 = st.columns([1.3, 1])
    with c1:
        st.markdown(
            f"""
            <div class="surface-card">
                <div style="font-size:1.18rem;font-weight:700;">{html.escape(str(emp.get('name')))} ({html.escape(str(emp.get('emp_id')))})</div>
                <div style="margin:0.35rem 0;">
                    <span class="tag-pill">{html.escape(str(emp.get('designation')))}</span>
                    <span class="tag-sky">{html.escape(str(emp.get('department')))}</span>
                    <span class="tag-sky">{html.escape(str(emp.get('office_location')))}</span>
                </div>
                <div style="font-size:0.85rem;line-height:1.6;margin-top:0.5rem;">
                    <strong>Email:</strong> <code>{html.escape(str(emp.get('email')))}</code><br>
                    <strong>System Role:</strong> <code>{html.escape(str(rbac.get('role')))}</code><br>
                    <strong>Experience:</strong> {emp.get('experience_years')} years &middot; <strong>Joined:</strong> {emp.get('joining_date')}<br>
                    <strong>Own CTC:</strong> {emp.get('ctc_lpa')} LPA<br>
                    <strong>Reporting Manager:</strong> {html.escape(str(emp.get('reporting_manager_name') or 'Board of Directors'))}
                    ({html.escape(str(emp.get('reporting_manager_id') or 'N/A'))}, {html.escape(str(emp.get('reporting_manager_designation') or 'Board'))})<br>
                    <strong>Department Head:</strong> {html.escape(str(emp.get('department_head_name') or 'CEO'))}
                    ({html.escape(str(emp.get('department_head_id') or 'EMP001'))})
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            f"""
            <div class="surface-card" style="margin-bottom:0.65rem;">
                <strong>Leave Balance</strong><br>
                Casual: <strong>{leave.get('casual', 0)}</strong> days &middot;
                Sick: <strong>{leave.get('sick', 0)}</strong> days &middot;
                Earned: <strong>{leave.get('earned', 0)}</strong> days
            </div>
            """,
            unsafe_allow_html=True,
        )
        if perf:
            st.markdown("**Performance History**")
            st.dataframe(pd.DataFrame(perf)[["year", "rating", "notes"]], use_container_width=True, hide_index=True)

    st.markdown("#### Reporting Chain (Upward to CEO)")
    chain_nodes = [f"{emp.get('emp_id')} {emp.get('name')} ({emp.get('designation')})"] + [
        f"{a['emp_id']} {a['name']} ({a['designation']})" for a in emp.get("higher_authorities", [])
    ]
    st.markdown(
        '<div class="chain-wrap">'
        + ' <span class="chain-arrow">&rarr;</span> '.join(f'<span class="chain-step">{html.escape(n)}</span>' for n in chain_nodes)
        + "</div>",
        unsafe_allow_html=True,
    )

    st.markdown("#### Role-Based Access Permissions (RBAC)")
    _render_permissions_table(rbac.get("permissions", {}))


def _style_audit_rows(row: pd.Series) -> list[str]:
    action_val = str(row.get("action", "")).lower()
    if action_val == "blocked":
        return ["background-color: #FEF2F2; color: #991B1B;" for _ in row]
    if action_val == "allowed":
        return ["background-color: #ECFDF5; color: #065F46;" for _ in row]
    return ["" for _ in row]


def render_settings_page(role: str, current_privacy: str) -> None:
    ok, prof = _api_get("/api/profile")
    emp = prof.get("employee", {}) if ok else {}
    rbac = prof.get("rbac", {}) if ok else {}

    s1, s2 = st.columns(2)
    with s1:
        st.markdown(
            f"""
            <div class="surface-card">
                <strong>User &amp; Role Information</strong><br>
                Name: {html.escape(str(emp.get('name', '')))} (<code>{html.escape(str(emp.get('emp_id', '')))}</code>)<br>
                Designation: {html.escape(str(emp.get('designation', '')))}<br>
                Department: {html.escape(str(emp.get('department', '')))}<br>
                Reporting Manager: {html.escape(str(emp.get('reporting_manager_name') or 'Board of Directors'))}
                ({html.escape(str(emp.get('reporting_manager_id') or 'N/A'))})
            </div>
            """,
            unsafe_allow_html=True,
        )
    with s2:
        st.markdown(
            f"""
            <div class="surface-card">
                <strong>Application &amp; Security Configuration</strong><br>
                Theme: <strong>Light Enterprise Theme</strong><br>
                RBAC Role: <code>{html.escape(role)}</code> (Scope: <code>{html.escape(str(rbac.get('permissions', {}).get('scope', 'self')))}</code>)<br>
                Privacy Guardrails: <strong>{current_privacy.upper()}</strong><br>
                RAG Engine: ChromaDB + <code>BAAI/bge-small-en-v1.5</code> + <code>llama3.2:3b</code>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("#### Access Permissions Matrix")
    _render_permissions_table(rbac.get("permissions", {}))

    if role == "hr":
        st.markdown("---")
        st.markdown("#### HR Security Audit Log")
        ok_a, payload = _api_get("/audit", params={"limit": 500})
        if not ok_a:
            st.error(str(payload))
            return
        logs: list[dict[str, Any]] = payload.get("logs", [])
        total_count = len(logs)
        allowed_count = sum(1 for row in logs if row.get("action") == "allowed")
        blocked_count = sum(1 for row in logs if row.get("action") == "blocked")
        m1, m2, m3 = st.columns(3)
        m1.metric("Total Logged Calls", total_count)
        m2.metric("Allowed", allowed_count)
        m3.metric("Blocked", blocked_count)
        if logs:
            df = pd.DataFrame(logs)
            cols = [c for c in ["timestamp", "user", "role", "action", "question", "block_reason", "latency_ms"] if c in df.columns]
            st.dataframe(df[cols].style.apply(_style_audit_rows, axis=1), use_container_width=True, hide_index=True)


# ---------------------------------------------------------------------------
# Main Entrypoint
# ---------------------------------------------------------------------------


def main() -> None:
    st.set_page_config(
        page_title="Vistara Tech Solutions — Enterprise Knowledge Portal",
        page_icon="V",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    _inject_light_theme_css()

    if not st.session_state.get("jwt_token") or not st.session_state.get("user"):
        render_login_page()
        return

    # Show leave confirmation dialog if user attempted navigation while AI generation was active
    if st.session_state.get("pending_nav_action") and st.session_state.get("is_generating"):
        _render_leave_confirmation_dialog()

    # Attach browser unload guard whenever a backend generation is active
    _render_browser_unload_guard()

    privacy_mode = _api_get_health()
    role = str(st.session_state["user"].get("role", "employee")).lower()
    active_page = render_sidebar(role, privacy_mode)

    subtitles = {
        "Dashboard": "Company overview, workforce metrics, department distribution & project status.",
        "AI Chat": "Dedicated AI conversation workspace with live generation, citations & lifecycle protection.",
        "Chat History": "Browse, resume, or manage your saved conversations.",
        "Employee Directory": "Searchable directory (colleague compensation & personal PII protected by RBAC).",
        "Organizational Hierarchy": "Interactive reporting ladder from CEO to individual contributors.",
        "Departments": "Department heads, responsibilities & headcount breakdown.",
        "Projects": "Enterprise delivery portfolio, leadership & team structure.",
        "Profile": "Your identity, reporting manager, leave, performance & RBAC permissions.",
        "Settings": "System configuration, RBAC access matrix & HR security controls.",
    }
    render_header_with_breadcrumbs(active_page, subtitles.get(active_page, ""))

    if active_page == "Dashboard":
        render_dashboard()
    elif active_page == "AI Chat":
        render_ai_chat_page(role)
    elif active_page == "Chat History":
        render_chat_history_page()
    elif active_page == "Employee Directory":
        render_employee_directory_page()
    elif active_page == "Organizational Hierarchy":
        render_hierarchy_page()
    elif active_page == "Departments":
        render_departments_page()
    elif active_page == "Projects":
        render_projects_page()
    elif active_page == "Profile":
        render_profile_page()
    elif active_page == "Settings":
        render_settings_page(role, privacy_mode)


if __name__ == "__main__":
    main()
