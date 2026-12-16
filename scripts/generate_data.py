"""Generate comprehensive Vistara Tech Solutions Pvt. Ltd. corporate dataset.

Populates:
1. SQLite HRMS & Enterprise Knowledge database (data/hrms.db) with 1,500 employees
   across the full 15-tier hierarchy (CEO -> CTO/COO -> EVP -> SVP -> VP -> Director ->
   Department Head -> Engineering Manager -> Project Manager -> Technical Lead -> Team Lead ->
   Senior Software Engineer -> Software Engineer -> Associate Software Engineer -> Intern),
   department-specific hierarchies (HR, Finance, Security, QA, DevOps, AI/ML, Software Dev,
   Cloud, Data Engineering), 6 enterprise projects, cross-functional team assignments,
   payroll, leave balances, performance reviews, designation CTC bands, and role-based users.
2. Structured JSON files in data/vistara/ + root employee_role_mapping.json.
3. Searchable PDF documents in data/vistara/ (company_policies.pdf, project_documentation.pdf).

The script is deterministic (seed=42) and rerunnable.
"""

from __future__ import annotations

import json
import random
import sqlite3
import sys
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import bcrypt
from faker import Faker

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.pdf_utils import write_text_pdf  # noqa: E402

SEED = 42
DB_PATH = PROJECT_ROOT / "data" / "hrms.db"
VISTARA_DIR = PROJECT_ROOT / "data" / "vistara"
POLICIES_DIR = PROJECT_ROOT / "data" / "policies"

OFFICE_LOCATIONS = ["Bengaluru", "Hyderabad", "Chennai", "Pune", "Mumbai", "Delhi"]
OFFICE_WEIGHTS = [0.36, 0.18, 0.14, 0.14, 0.10, 0.08]
BANK_IFSC_PREFIXES = ["HDFC", "SBIN", "ICIC", "AXIS", "KKBK", "UTIB", "PUNB", "BARB"]
PERFORMANCE_YEARS = [2024, 2025]

DESIGNATION_SPECS: dict[str, dict[str, Any]] = {
    "CEO": {"level": 1, "sys_role": "ceo", "min_ctc": 145.0, "max_ctc": 165.0, "exp": (21, 26)},
    "CTO": {"level": 2, "sys_role": "cto", "min_ctc": 102.0, "max_ctc": 118.0, "exp": (18, 23)},
    "COO": {"level": 2, "sys_role": "coo", "min_ctc": 95.0, "max_ctc": 112.0, "exp": (18, 22)},
    "EVP": {"level": 3, "sys_role": "evp", "min_ctc": 82.0, "max_ctc": 96.0, "exp": (16, 21)},
    "SVP": {"level": 4, "sys_role": "svp", "min_ctc": 72.0, "max_ctc": 85.0, "exp": (15, 19)},
    "VP": {"level": 5, "sys_role": "vp", "min_ctc": 60.0, "max_ctc": 74.0, "exp": (13, 18)},
    "Director": {"level": 6, "sys_role": "director", "min_ctc": 44.0, "max_ctc": 58.0, "exp": (11, 16)},
    "Department Head": {"level": 7, "sys_role": "department_head", "min_ctc": 38.0, "max_ctc": 48.0, "exp": (10, 14)},
    "Engineering Manager": {"level": 8, "sys_role": "engineering_manager", "min_ctc": 30.0, "max_ctc": 40.0, "exp": (8, 13)},
    "Security Engineering Manager": {"level": 8, "sys_role": "engineering_manager", "min_ctc": 31.0, "max_ctc": 41.0, "exp": (8, 13)},
    "HR Manager": {"level": 8, "sys_role": "hr", "min_ctc": 22.0, "max_ctc": 32.0, "exp": (7, 12)},
    "Finance Manager": {"level": 8, "sys_role": "finance", "min_ctc": 24.0, "max_ctc": 34.0, "exp": (7, 12)},
    "Project Manager": {"level": 9, "sys_role": "project_manager", "min_ctc": 24.0, "max_ctc": 33.0, "exp": (7, 11)},
    "Technical Lead": {"level": 10, "sys_role": "technical_lead", "min_ctc": 21.0, "max_ctc": 29.0, "exp": (6, 10)},
    "Security Architect": {"level": 10, "sys_role": "technical_lead", "min_ctc": 22.0, "max_ctc": 30.0, "exp": (6, 10)},
    "Team Lead": {"level": 11, "sys_role": "team_lead", "min_ctc": 17.5, "max_ctc": 23.5, "exp": (5, 8)},
    "Senior Software Engineer": {"level": 12, "sys_role": "employee", "min_ctc": 14.0, "max_ctc": 20.0, "exp": (4, 7)},
    "Senior Security Engineer": {"level": 12, "sys_role": "employee", "min_ctc": 14.5, "max_ctc": 21.0, "exp": (4, 7)},
    "Software Engineer": {"level": 13, "sys_role": "employee", "min_ctc": 8.5, "max_ctc": 13.5, "exp": (2, 4)},
    "Security Engineer": {"level": 13, "sys_role": "employee", "min_ctc": 9.0, "max_ctc": 14.0, "exp": (2, 4)},
    "Associate Software Engineer": {"level": 14, "sys_role": "employee", "min_ctc": 5.0, "max_ctc": 7.8, "exp": (0.8, 2)},
    "Security Analyst": {"level": 14, "sys_role": "employee", "min_ctc": 5.2, "max_ctc": 8.2, "exp": (1, 3)},
    "HR Business Partner": {"level": 11, "sys_role": "hr", "min_ctc": 14.0, "max_ctc": 21.0, "exp": (4, 8)},
    "Talent Acquisition Specialist": {"level": 12, "sys_role": "hr", "min_ctc": 8.0, "max_ctc": 14.0, "exp": (2, 6)},
    "HR Operations Specialist": {"level": 13, "sys_role": "hr", "min_ctc": 5.5, "max_ctc": 10.5, "exp": (1, 4)},
    "Senior Financial Analyst": {"level": 11, "sys_role": "finance", "min_ctc": 15.0, "max_ctc": 22.0, "exp": (4, 8)},
    "Payroll Specialist": {"level": 12, "sys_role": "finance", "min_ctc": 8.5, "max_ctc": 14.0, "exp": (2, 6)},
    "Accountant": {"level": 13, "sys_role": "finance", "min_ctc": 5.5, "max_ctc": 10.0, "exp": (1, 4)},
    "Facilities & Admin Specialist": {"level": 13, "sys_role": "employee", "min_ctc": 4.8, "max_ctc": 8.5, "exp": (1, 5)},
    "Intern": {"level": 15, "sys_role": "intern", "min_ctc": 2.4, "max_ctc": 3.6, "exp": (0.1, 0.6)},
}

DEPARTMENT_BLUEPRINTS: list[dict[str, Any]] = [
    {
        "dept_id": "DEPT-AIML",
        "name": "Artificial Intelligence and Machine Learning",
        "total": 210,
        "vp_count": 1,
        "reports_to": "SVP_TECH",
        "directors": 2,
        "dept_heads": 1,
        "managers": 4,
        "pms": 6,
        "tech_leads": 12,
        "team_leads": 20,
        "ic_weights": [
            ("Senior Software Engineer", 0.32),
            ("Software Engineer", 0.38),
            ("Associate Software Engineer", 0.22),
            ("Intern", 0.08),
        ],
        "locations": ["Bengaluru", "Hyderabad", "Pune"],
        "skills": ["Python", "PyTorch", "LangChain", "RAG", "Transformers", "Vector Databases", "FastAPI", "MLOps"],
        "projects": ["VISTA-AI", "DATAPULSE"],
        "responsibilities": (
            "Designs and delivers enterprise generative AI assistants, retrieval-augmented generation "
            "pipelines, NLP/LLM fine-tuning, computer vision models, and responsible AI evaluation frameworks."
        ),
    },
    {
        "dept_id": "DEPT-SWD",
        "name": "Software Development",
        "total": 356,
        "vp_count": 1,
        "reports_to": "SVP_TECH",
        "directors": 3,
        "dept_heads": 1,
        "managers": 6,
        "pms": 12,
        "tech_leads": 24,
        "team_leads": 36,
        "ic_weights": [
            ("Senior Software Engineer", 0.32),
            ("Software Engineer", 0.38),
            ("Associate Software Engineer", 0.22),
            ("Intern", 0.08),
        ],
        "locations": ["Bengaluru", "Hyderabad", "Chennai", "Pune", "Mumbai"],
        "skills": ["Java", "Spring Boot", "Python", "TypeScript", "React", "Next.js", "Microservices", "PostgreSQL"],
        "projects": ["VISTA-AI", "FINEDGE", "NEXUS-ERP"],
        "responsibilities": (
            "Builds scalable backend microservices, enterprise web applications, API ecosystems, "
            "and core financial and ERP software products for global and Indian enterprise clients."
        ),
    },
    {
        "dept_id": "DEPT-CLD",
        "name": "Cloud Computing",
        "total": 180,
        "vp_count": 1,
        "reports_to": "EVP_SEC_CLD",
        "directors": 2,
        "dept_heads": 1,
        "managers": 4,
        "pms": 6,
        "tech_leads": 10,
        "team_leads": 18,
        "ic_weights": [
            ("Senior Software Engineer", 0.34),
            ("Software Engineer", 0.38),
            ("Associate Software Engineer", 0.21),
            ("Intern", 0.07),
        ],
        "locations": ["Bengaluru", "Chennai", "Pune", "Hyderabad"],
        "skills": ["AWS", "Azure", "GCP", "Terraform", "Kubernetes", "Docker", "Go", "Networking"],
        "projects": ["CLOUDNEX", "VISTA-AI", "NEXUS-ERP"],
        "responsibilities": (
            "Architects multi-cloud landing zones, container orchestration platforms, cloud-native "
            "modernization migrations, FinOps optimization, and high-availability infrastructure."
        ),
    },
    {
        "dept_id": "DEPT-SEC",
        "name": "Cybersecurity",
        "total": 150,
        "vp_count": 1,
        "reports_to": "EVP_SEC_CLD",
        "directors": 2,
        "dept_heads": 1,
        "managers": 3,
        "mgr_title": "Security Engineering Manager",
        "pms": 4,
        "tech_leads": 8,
        "tech_lead_title": "Security Architect",
        "team_leads": 14,
        "ic_weights": [
            ("Senior Security Engineer", 0.34),
            ("Security Engineer", 0.38),
            ("Security Analyst", 0.22),
            ("Intern", 0.06),
        ],
        "locations": ["Bengaluru", "Mumbai", "Delhi", "Hyderabad"],
        "skills": ["Zero-Trust IAM", "SIEM", "Rust", "Python", "OPA", "AppSec", "ISO 27001", "Cloud Security"],
        "projects": ["SECUREX", "FINEDGE", "CLOUDNEX"],
        "responsibilities": (
            "Operates enterprise zero-trust security architecture, SIEM threat detection, "
            "application security reviews, PCI-DSS/RBI compliance automation, and PII protection."
        ),
    },
    {
        "dept_id": "DEPT-DATA",
        "name": "Data Engineering",
        "total": 180,
        "vp_count": 1,
        "reports_to": "SVP_TECH",
        "directors": 2,
        "dept_heads": 1,
        "managers": 4,
        "pms": 6,
        "tech_leads": 10,
        "team_leads": 18,
        "ic_weights": [
            ("Senior Software Engineer", 0.33),
            ("Software Engineer", 0.39),
            ("Associate Software Engineer", 0.21),
            ("Intern", 0.07),
        ],
        "locations": ["Bengaluru", "Hyderabad", "Pune", "Chennai"],
        "skills": ["Apache Spark", "Kafka", "Apache Iceberg", "Snowflake", "dbt", "Airflow", "SQL", "Python"],
        "projects": ["DATAPULSE", "VISTA-AI", "FINEDGE"],
        "responsibilities": (
            "Builds real-time streaming pipelines, lakehouse architectures, ETL/ELT orchestration, "
            "enterprise data governance, and analytical feature stores."
        ),
    },
    {
        "dept_id": "DEPT-QA",
        "name": "Quality Assurance",
        "total": 140,
        "vp_count": 0,
        "reports_to": "SVP_TECH",
        "directors": 1,
        "dept_heads": 1,
        "managers": 3,
        "pms": 5,
        "tech_leads": 8,
        "team_leads": 14,
        "ic_weights": [
            ("Senior Software Engineer", 0.30),
            ("Software Engineer", 0.42),
            ("Associate Software Engineer", 0.21),
            ("Intern", 0.07),
        ],
        "locations": ["Chennai", "Bengaluru", "Pune", "Hyderabad"],
        "skills": ["Playwright", "Selenium", "Pytest", "JMeter", "API Testing", "Contract Testing", "CI/CD QA"],
        "projects": ["VISTA-AI", "CLOUDNEX", "SECUREX", "DATAPULSE", "FINEDGE", "NEXUS-ERP"],
        "responsibilities": (
            "Leads automated regression suites, performance & chaos testing, security QA gates, "
            "and release certification across all Vistara Tech delivery programs."
        ),
    },
    {
        "dept_id": "DEPT-DEVOPS",
        "name": "DevOps",
        "total": 117,
        "vp_count": 0,
        "reports_to": "EVP_SEC_CLD",
        "directors": 1,
        "dept_heads": 1,
        "managers": 2,
        "pms": 4,
        "tech_leads": 7,
        "team_leads": 12,
        "ic_weights": [
            ("Senior Software Engineer", 0.33),
            ("Software Engineer", 0.41),
            ("Associate Software Engineer", 0.20),
            ("Intern", 0.06),
        ],
        "locations": ["Bengaluru", "Pune", "Hyderabad", "Chennai"],
        "skills": ["Kubernetes", "GitHub Actions", "ArgoCD", "Prometheus", "Grafana", "Terraform", "Linux", "SRE"],
        "projects": ["CLOUDNEX", "VISTA-AI", "SECUREX", "DATAPULSE", "FINEDGE"],
        "responsibilities": (
            "Maintains CI/CD automation, GitOps deployment pipelines, observability stacks, "
            "incident response SRE rotations, and production SLA compliance."
        ),
    },
    {
        "dept_id": "DEPT-HR",
        "name": "Human Resources",
        "total": 80,
        "vp_count": 1,
        "reports_to": "EVP_CORP",
        "directors": 1,
        "dept_heads": 1,
        "managers": 3,
        "mgr_title": "HR Manager",
        "pms": 0,
        "tech_leads": 0,
        "team_leads": 6,
        "lead_title": "HR Business Partner",
        "ic_weights": [
            ("HR Business Partner", 0.22),
            ("Talent Acquisition Specialist", 0.38),
            ("HR Operations Specialist", 0.32),
            ("Intern", 0.08),
        ],
        "locations": ["Bengaluru", "Mumbai", "Delhi", "Hyderabad", "Chennai", "Pune"],
        "skills": ["Talent Acquisition", "HRIS", "Compensation & Benefits", "Employee Relations", "L&D", "Labor Compliance"],
        "projects": ["NEXUS-ERP"],
        "responsibilities": (
            "Manages technical recruitment, onboarding, performance appraisal calibration, "
            "employee engagement, HR policy governance, compensation administration, and statutory labor compliance."
        ),
    },
    {
        "dept_id": "DEPT-FIN",
        "name": "Finance and Administration",
        "total": 80,
        "vp_count": 1,
        "reports_to": "EVP_CORP",
        "directors": 1,
        "dept_heads": 1,
        "managers": 3,
        "mgr_title": "Finance Manager",
        "pms": 0,
        "tech_leads": 0,
        "team_leads": 6,
        "lead_title": "Senior Financial Analyst",
        "ic_weights": [
            ("Senior Financial Analyst", 0.20),
            ("Payroll Specialist", 0.30),
            ("Accountant", 0.30),
            ("Facilities & Admin Specialist", 0.14),
            ("Intern", 0.06),
        ],
        "locations": ["Bengaluru", "Mumbai", "Delhi", "Pune"],
        "skills": ["FP&A", "Payroll & TDS", "GST Compliance", "IndAS", "Vendor Management", "Procurement", "Facilities Admin"],
        "projects": ["FINEDGE", "NEXUS-ERP"],
        "responsibilities": (
            "Oversees corporate financial planning, monthly payroll disbursement, TDS & GST filings, "
            "client billing, audit compliance, and pan-India office facilities administration."
        ),
    },
]

PROJECT_BLUEPRINTS: list[dict[str, Any]] = [
    {
        "project_id": "VISTA-AI",
        "name": "VISTA-AI – Enterprise AI and Knowledge Assistant",
        "short_name": "VISTA-AI",
        "business_domain": "Enterprise Generative AI & Knowledge Management",
        "client_name": "BharatFinCorp Limited",
        "description": (
            "Privacy-preserving enterprise RAG platform and multimodal internal knowledge assistant "
            "serving 25,000+ enterprise employees with role-based document access, PII redaction, "
            "and automated citation verification."
        ),
        "technology_stack": ["Python", "FastAPI", "LangChain", "ChromaDB", "PyTorch", "React", "Kubernetes", "AWS EKS"],
        "primary_dept": "Artificial Intelligence and Machine Learning",
        "supporting_depts": ["Software Development", "Data Engineering", "Quality Assurance", "DevOps"],
        "start_date": "2024-03-01",
        "end_date": "2026-06-30",
        "status": "Active - Production Phase 2",
        "dependencies": ["DATAPULSE (vector & document ingestion pipelines)", "SECUREX (zero-trust RBAC & PII guardrails)"],
    },
    {
        "project_id": "CLOUDNEX",
        "name": "CLOUDNEX – Cloud Infrastructure Modernization",
        "short_name": "CLOUDNEX",
        "business_domain": "Multi-Cloud Migration & Platform Engineering",
        "client_name": "Dakshin Logistics & Supply Chain Pvt. Ltd.",
        "description": (
            "End-to-end migration of legacy monolithic freight and warehouse systems into a resilient "
            "multi-region Kubernetes and Terraform-managed AWS/Azure landing zone."
        ),
        "technology_stack": ["Terraform", "Kubernetes", "AWS", "Azure", "Go", "Docker", "Prometheus", "Grafana"],
        "primary_dept": "Cloud Computing",
        "supporting_depts": ["DevOps", "Cybersecurity", "Quality Assurance"],
        "start_date": "2024-01-15",
        "end_date": "2026-03-31",
        "status": "Active - Migration Wave 3",
        "dependencies": ["SECUREX (cloud IAM & posture compliance)"],
    },
    {
        "project_id": "SECUREX",
        "name": "SECUREX – Enterprise Cybersecurity Platform",
        "short_name": "SECUREX",
        "business_domain": "Zero-Trust IAM, SIEM & Threat Intelligence",
        "client_name": "Navaratna Healthcare Network",
        "description": (
            "Unified zero-trust identity gateway, real-time SIEM telemetry engine, and automated "
            "compliance auditing platform protecting clinical and patient health records."
        ),
        "technology_stack": ["Rust", "Python", "Kafka", "Elasticsearch", "OpenTelemetry", "OPA", "Azure Sentinel"],
        "primary_dept": "Cybersecurity",
        "supporting_depts": ["Cloud Computing", "DevOps", "Quality Assurance"],
        "start_date": "2023-09-01",
        "end_date": "2025-12-31",
        "status": "Active - GA Rollout",
        "dependencies": ["CLOUDNEX (hardened Kubernetes runtime)"],
    },
    {
        "project_id": "DATAPULSE",
        "name": "DATAPULSE – Data Analytics and Engineering Platform",
        "short_name": "DATAPULSE",
        "business_domain": "Real-Time Lakehouse & BI Telemetry",
        "client_name": "Suryodaya Retail India Ltd.",
        "description": (
            "Petabyte-scale real-time lakehouse platform unifying omnichannel POS, inventory, "
            "and supply chain streams with automated dbt transformations and ML feature stores."
        ),
        "technology_stack": ["Apache Spark", "Apache Iceberg", "Kafka", "dbt", "Airflow", "Snowflake", "Python"],
        "primary_dept": "Data Engineering",
        "supporting_depts": ["Artificial Intelligence and Machine Learning", "DevOps", "Quality Assurance"],
        "start_date": "2024-05-01",
        "end_date": "2026-09-30",
        "status": "Active - Optimization & Feature Store",
        "dependencies": ["CLOUDNEX (managed EKS & object storage infrastructure)"],
    },
    {
        "project_id": "FINEDGE",
        "name": "FINEDGE – Financial Technology Solutions",
        "short_name": "FINEDGE",
        "business_domain": "Core Payments, UPI Switching & Regulatory Engine",
        "client_name": "Samriddhi Cooperative Bank",
        "description": (
            "High-throughput ISO-20022 payment settlement engine, real-time UPI reconciliation hub, "
            "and automated RBI regulatory reporting suite."
        ),
        "technology_stack": ["Java", "Spring Boot", "PostgreSQL", "Redis", "Kafka", "React", "TypeScript"],
        "primary_dept": "Software Development",
        "supporting_depts": ["Cybersecurity", "Data Engineering", "Quality Assurance", "Finance and Administration"],
        "start_date": "2024-07-01",
        "end_date": "2026-12-31",
        "status": "Active - UAT & Compliance Audit",
        "dependencies": ["SECUREX (PCI-DSS & fraud detection)", "DATAPULSE (transaction analytics)"],
    },
    {
        "project_id": "NEXUS-ERP",
        "name": "NEXUS-ERP – Enterprise Resource & Workforce Platform",
        "short_name": "NEXUS-ERP",
        "business_domain": "Enterprise SaaS & Workforce Automation",
        "client_name": "Kaveri Manufacturing Systems Ltd.",
        "description": (
            "Modern modular ERP platform covering multi-plant procurement, workforce scheduling, "
            "HRMS workflows, and financial ledger consolidation."
        ),
        "technology_stack": ["TypeScript", "Next.js", "Node.js", "PostgreSQL", "GraphQL", "Docker", "AWS"],
        "primary_dept": "Software Development",
        "supporting_depts": ["Cloud Computing", "Quality Assurance", "Human Resources", "Finance and Administration"],
        "start_date": "2023-02-01",
        "end_date": "2025-04-30",
        "status": "Completed - Maintenance & Support",
        "dependencies": ["CLOUDNEX (CI/CD & container orchestration)"],
    },
]

RATING_NOTES: dict[int, list[str]] = {
    1: [
        "Did not meet core role expectations; performance improvement plan initiated.",
        "Missed key quarterly deliverables and requires closer technical mentoring.",
    ],
    2: [
        "Partially met expectations; needs improvement in execution velocity and ownership.",
        "Consistent effort, though sprint delivery quality fell slightly short of targets.",
    ],
    3: [
        "Met all role expectations reliably and collaborated well across cross-functional squads.",
        "Solid, steady engineering delivery with consistent completion of sprint objectives.",
    ],
    4: [
        "Exceeded expectations on key client milestones and mentored junior engineers.",
        "Delivered high-impact outcomes ahead of schedule with strong architectural ownership.",
    ],
    5: [
        "Outstanding performance; drove mission-critical initiatives and set a benchmark for peers.",
        "Exceptional leadership and execution resulting in measurable client and business impact.",
    ],
}


def init_schema(conn: sqlite3.Connection) -> None:
    """Drop and recreate all SQLite tables cleanly."""
    conn.executescript(
        """
        PRAGMA foreign_keys = OFF;

        DROP TABLE IF EXISTS project_assignments;
        DROP TABLE IF EXISTS projects;
        DROP TABLE IF EXISTS departments;
        DROP TABLE IF EXISTS designation_bands;
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS performance;
        DROP TABLE IF EXISTS leave_balance;
        DROP TABLE IF EXISTS payroll;
        DROP TABLE IF EXISTS employees;

        PRAGMA foreign_keys = ON;

        CREATE TABLE employees (
            emp_id             TEXT PRIMARY KEY,
            name               TEXT NOT NULL,
            dept               TEXT NOT NULL,
            role               TEXT NOT NULL,
            designation        TEXT NOT NULL,
            system_role        TEXT NOT NULL,
            manager_id         TEXT,
            department_head_id TEXT,
            email              TEXT NOT NULL UNIQUE,
            phone              TEXT NOT NULL,
            aadhaar            TEXT NOT NULL UNIQUE CHECK (length(aadhaar) = 12),
            pan                TEXT NOT NULL UNIQUE CHECK (length(pan) = 10),
            ifsc               TEXT NOT NULL CHECK (length(ifsc) = 11),
            experience_years   REAL NOT NULL,
            ctc_lpa            REAL NOT NULL,
            joining_date       TEXT NOT NULL,
            office_location    TEXT NOT NULL,
            skills             TEXT NOT NULL,
            current_projects   TEXT NOT NULL,
            FOREIGN KEY (manager_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE departments (
            dept_id             TEXT PRIMARY KEY,
            name                TEXT NOT NULL UNIQUE,
            head_id             TEXT,
            reports_to_exec     TEXT,
            employee_count      INTEGER NOT NULL,
            primary_locations   TEXT NOT NULL,
            responsibilities    TEXT NOT NULL,
            associated_projects TEXT NOT NULL,
            key_skills          TEXT NOT NULL
        );

        CREATE TABLE projects (
            project_id           TEXT PRIMARY KEY,
            name                 TEXT NOT NULL,
            short_name           TEXT NOT NULL,
            description          TEXT NOT NULL,
            business_domain      TEXT NOT NULL,
            client_name          TEXT NOT NULL,
            technology_stack     TEXT NOT NULL,
            project_manager_id   TEXT NOT NULL,
            technical_lead_id    TEXT NOT NULL,
            team_lead_id         TEXT NOT NULL,
            executive_sponsor_id TEXT NOT NULL,
            start_date           TEXT NOT NULL,
            end_date             TEXT NOT NULL,
            status               TEXT NOT NULL,
            dependencies         TEXT NOT NULL
        );

        CREATE TABLE project_assignments (
            project_id      TEXT NOT NULL,
            emp_id          TEXT NOT NULL,
            project_role    TEXT NOT NULL,
            project_lead_id TEXT NOT NULL,
            responsibility  TEXT NOT NULL,
            PRIMARY KEY (project_id, emp_id),
            FOREIGN KEY (project_id) REFERENCES projects (project_id),
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE designation_bands (
            designation        TEXT PRIMARY KEY,
            level_order        INTEGER NOT NULL,
            min_ctc_lpa        REAL NOT NULL,
            max_ctc_lpa        REAL NOT NULL,
            avg_ctc_lpa        REAL NOT NULL,
            typical_experience TEXT NOT NULL
        );

        CREATE TABLE payroll (
            emp_id    TEXT PRIMARY KEY,
            ctc       INTEGER NOT NULL,
            basic     INTEGER NOT NULL,
            bank_acct TEXT NOT NULL UNIQUE,
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE leave_balance (
            emp_id TEXT PRIMARY KEY,
            casual INTEGER NOT NULL,
            sick   INTEGER NOT NULL,
            earned INTEGER NOT NULL,
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE performance (
            emp_id TEXT NOT NULL,
            year   INTEGER NOT NULL,
            rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
            notes  TEXT NOT NULL,
            PRIMARY KEY (emp_id, year),
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE users (
            username      TEXT PRIMARY KEY,
            emp_id        TEXT NOT NULL UNIQUE,
            role          TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );
        """
    )


def unique_aadhaar(rng: random.Random, seen: set[str]) -> str:
    while True:
        candidate = f"{rng.randint(2, 9)}{rng.randint(0, 10**11 - 1):011d}"
        if candidate not in seen:
            seen.add(candidate)
            return candidate


def unique_pan(rng: random.Random, seen: set[str]) -> str:
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    while True:
        prefix = "".join(rng.choices(letters, k=3)) + "P" + rng.choice(letters)
        digits = f"{rng.randint(0, 9999):04d}"
        suffix = rng.choice(letters)
        candidate = f"{prefix}{digits}{suffix}"
        if candidate not in seen:
            seen.add(candidate)
            return candidate


def generate_ifsc(rng: random.Random) -> str:
    bank = rng.choice(BANK_IFSC_PREFIXES)
    branch = f"{rng.randint(1, 999999):06d}"
    return f"{bank}0{branch}"


def unique_bank_acct(rng: random.Random, seen: set[str]) -> str:
    while True:
        candidate = f"{rng.randint(10**11, 10**12 - 1)}"
        if candidate not in seen:
            seen.add(candidate)
            return candidate


def unique_email(name: str, emp_id: str, seen: set[str]) -> str:
    parts = [part.lower() for part in name.replace(".", " ").split() if part.isalpha()]
    base = ".".join(parts) if parts else emp_id.lower()
    candidate = f"{base}@vistaratech.in"
    if candidate not in seen:
        seen.add(candidate)
        return candidate
    suffix_candidate = f"{base}.{emp_id.lower()}@vistaratech.in"
    seen.add(suffix_candidate)
    return suffix_candidate


def generate_phone(rng: random.Random) -> str:
    return f"+91-{rng.randint(6, 9)}{rng.randint(0, 10**9 - 1):09d}"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def _build_hierarchy_chain(emp_id: str, emp_by_id: dict[str, dict[str, Any]]) -> list[dict[str, str]]:
    chain: list[dict[str, str]] = []
    seen: set[str] = {emp_id}
    curr_mgr = emp_by_id[emp_id]["reporting_manager_id"]
    while curr_mgr and curr_mgr not in seen and curr_mgr in emp_by_id:
        seen.add(curr_mgr)
        mgr = emp_by_id[curr_mgr]
        chain.append(
            {
                "emp_id": mgr["emp_id"],
                "name": mgr["name"],
                "designation": mgr["designation"],
                "department": mgr["department"],
            }
        )
        curr_mgr = mgr["reporting_manager_id"]
    return chain


def _update_policy_markdowns() -> None:
    for md_path in sorted(POLICIES_DIR.glob("*.md")):
        content = md_path.read_text(encoding="utf-8")
        if "AcmeCorp" in content:
            md_path.write_text(content.replace("AcmeCorp", "Vistara Tech Solutions Pvt. Ltd."), encoding="utf-8")


def generate_all_data(db_path: Path = DB_PATH, out_dir: Path = VISTARA_DIR) -> dict[str, Any]:
    """Generate deterministic Vistara Tech Solutions dataset across SQLite, JSON, and PDF."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    _update_policy_markdowns()

    Faker.seed(SEED)
    fake = Faker("en_IN")
    fake.seed_instance(SEED)
    rng = random.Random(SEED)

    seen_aadhaar: set[str] = set()
    seen_pan: set[str] = set()
    seen_emails: set[str] = set()
    seen_accts: set[str] = set()

    employees: list[dict[str, Any]] = []
    emp_by_id: dict[str, dict[str, Any]] = {}
    payroll_rows: list[tuple[Any, ...]] = []
    leave_rows: list[tuple[Any, ...]] = []
    performance_rows: list[tuple[Any, ...]] = []

    emp_counter = 1
    used_names: set[str] = set()

    def next_unique_name() -> str:
        for _ in range(25):
            candidate = f"{fake.first_name()} {fake.last_name()}"
            if candidate not in used_names:
                used_names.add(candidate)
                return candidate
        return f"{fake.first_name()} {fake.last_name()}"

    def add_employee(
        dept: str,
        designation: str,
        manager_id: str | None,
        dept_head_id: str | None,
        location: str,
        skill_pool: list[str],
        fixed_name: str | None = None,
    ) -> str:
        nonlocal emp_counter
        emp_id = f"EMP{emp_counter:03d}"
        emp_counter += 1

        name = fixed_name or next_unique_name()
        used_names.add(name)
        email = unique_email(name, emp_id, seen_emails)
        phone = generate_phone(rng)
        aadhaar = unique_aadhaar(rng, seen_aadhaar)
        pan = unique_pan(rng, seen_pan)
        ifsc = generate_ifsc(rng)

        spec = DESIGNATION_SPECS[designation]
        ctc_lpa = round(rng.uniform(spec["min_ctc"], spec["max_ctc"]), 2)
        exp_years = round(rng.uniform(spec["exp"][0], spec["exp"][1]), 1)
        days_ago = rng.randint(60, min(3400, int(exp_years * 300) + 180))
        joining_dt = (date(2026, 12, 1) - timedelta(days=days_ago)).isoformat()

        k_skills = min(len(skill_pool), rng.randint(3, 5))
        skills = rng.sample(skill_pool, k=k_skills) if skill_pool else ["Enterprise Strategy", "Leadership"]

        rec: dict[str, Any] = {
            "emp_id": emp_id,
            "name": name,
            "email": email,
            "designation": designation,
            "role": designation,
            "system_role": spec["sys_role"],
            "department": dept,
            "experience_years": exp_years,
            "ctc_lpa": ctc_lpa,
            "joining_date": joining_dt,
            "office_location": location,
            "skills": skills,
            "current_projects": [],
            "reporting_manager_id": manager_id,
            "reporting_manager_name": None,
            "reporting_manager_designation": None,
            "department_head_id": dept_head_id,
            "department_head_name": None,
            "department_head_designation": None,
            "higher_authorities": [],
            "direct_reports": [],
            "_pii": {"phone": phone, "aadhaar": aadhaar, "pan": pan, "ifsc": ifsc},
        }
        employees.append(rec)
        emp_by_id[emp_id] = rec

        ctc_inr = int(round(ctc_lpa * 100_000))
        basic_inr = round(ctc_inr * 0.45 / 1000) * 1000
        bank_acct = unique_bank_acct(rng, seen_accts)
        payroll_rows.append((emp_id, ctc_inr, basic_inr, bank_acct))

        leave_rows.append((emp_id, rng.randint(2, 12), rng.randint(2, 12), rng.randint(5, 30)))

        for year in PERFORMANCE_YEARS:
            rating = rng.choices([1, 2, 3, 4, 5], weights=[4, 10, 38, 32, 16], k=1)[0]
            performance_rows.append((emp_id, year, rating, rng.choice(RATING_NOTES[rating])))

        return emp_id

    # 1. Executive Leadership (7 employees: CEO -> CTO/COO -> EVP -> SVP)
    ceo_id = add_employee("Executive Leadership", "CEO", None, "EMP001", "Bengaluru", ["Corporate Strategy", "Board Governance"], "Raghavendra Kulkarni")
    cto_id = add_employee("Executive Leadership", "CTO", ceo_id, ceo_id, "Bengaluru", ["Enterprise Architecture", "Generative AI", "Cloud Platforms"], "Dr. Anirudh Krishnan")
    coo_id = add_employee("Executive Leadership", "COO", ceo_id, ceo_id, "Bengaluru", ["Delivery Operations", "People Operations", "P&L Management"], "Meenakshi Subramanian")
    evp_tech_id = add_employee("Executive Leadership", "EVP", cto_id, ceo_id, "Bengaluru", ["AI Platforms", "Software Engineering", "Global Delivery"], "Siddharth Venkataraman")
    evp_sec_cld_id = add_employee("Executive Leadership", "EVP", cto_id, ceo_id, "Bengaluru", ["Cloud Infrastructure", "Zero-Trust Security", "SRE"], "Kavitha Narayanan")
    evp_corp_id = add_employee("Executive Leadership", "EVP", coo_id, ceo_id, "Mumbai", ["People Strategy", "Corporate Finance", "Compliance"], "Rajeshwar Deshpande")
    svp_tech_id = add_employee("Executive Leadership", "SVP", evp_tech_id, ceo_id, "Bengaluru", ["Platform Engineering", "Program Governance"], "Nandini Srinivasan")

    exec_map = {
        "SVP_TECH": svp_tech_id,
        "EVP_SEC_CLD": evp_sec_cld_id,
        "EVP_CORP": evp_corp_id,
    }

    dept_roles_index: dict[str, dict[str, list[str]]] = {}
    departments_json: list[dict[str, Any]] = [
        {
            "dept_id": "DEPT-EXEC",
            "name": "Executive Leadership",
            "head_id": ceo_id,
            "head_name": emp_by_id[ceo_id]["name"],
            "head_designation": "CEO",
            "reports_to_exec": "Board of Directors",
            "employee_count": 7,
            "primary_locations": ["Bengaluru", "Mumbai"],
            "responsibilities": (
                "Sets corporate vision, technology roadmap, enterprise governance, client partnerships, "
                "and operational oversight across all global delivery centers."
            ),
            "associated_projects": [p["project_id"] for p in PROJECT_BLUEPRINTS],
            "key_skills": ["Corporate Strategy", "Enterprise Architecture", "Global Delivery"],
        }
    ]

    demo_accounts_map: dict[str, str] = {
        "ceo": ceo_id,
        "cto": cto_id,
    }

    # 2. Populate the 9 operational departments with realistic tier chains
    for bp in DEPARTMENT_BLUEPRINTS:
        dept_name = bp["name"]
        exec_parent = exec_map[bp["reports_to"]]
        locs = bp["locations"]
        skills = bp["skills"]

        roles_idx: dict[str, list[str]] = defaultdict(list)
        dept_roles_index[dept_name] = roles_idx
        created = 0

        # Optional VP
        vp_ids: list[str] = []
        for idx in range(bp["vp_count"]):
            vid = add_employee(dept_name, "VP", exec_parent, None, locs[idx % len(locs)], skills)
            vp_ids.append(vid)
            roles_idx["VP"].append(vid)
            created += 1

        # Directors (under VP or exec_parent)
        dir_parents = vp_ids if vp_ids else [exec_parent]
        director_ids: list[str] = []
        for idx in range(bp["directors"]):
            did = add_employee(dept_name, "Director", dir_parents[idx % len(dir_parents)], None, locs[idx % len(locs)], skills)
            director_ids.append(did)
            roles_idx["Director"].append(did)
            created += 1
            if "director" not in demo_accounts_map and dept_name == "Software Development":
                demo_accounts_map["director"] = did

        # Department Head (under Director)
        dh_parents = director_ids if director_ids else dir_parents
        dept_head_ids: list[str] = []
        for idx in range(bp["dept_heads"]):
            dhid = add_employee(dept_name, "Department Head", dh_parents[idx % len(dh_parents)], None, locs[idx % len(locs)], skills)
            dept_head_ids.append(dhid)
            roles_idx["Department Head"].append(dhid)
            created += 1

        canonical_head_id = dept_head_ids[0]
        # Backfill department_head_id for VP/Director/Department Head in this department
        for eid_top in vp_ids + director_ids + dept_head_ids:
            emp_by_id[eid_top]["department_head_id"] = canonical_head_id

        if "department_head" not in demo_accounts_map and dept_name == "Artificial Intelligence and Machine Learning":
            demo_accounts_map["department_head"] = canonical_head_id

        # Managers (Engineering Manager / Security Engineering Manager / HR Manager / Finance Manager)
        mgr_title = bp.get("mgr_title", "Engineering Manager")
        mgr_ids: list[str] = []
        for idx in range(bp["managers"]):
            mid = add_employee(dept_name, mgr_title, dept_head_ids[idx % len(dept_head_ids)], canonical_head_id, locs[idx % len(locs)], skills)
            mgr_ids.append(mid)
            roles_idx[mgr_title].append(mid)
            created += 1
            if dept_name == "Software Development" and "engineering_manager" not in demo_accounts_map:
                demo_accounts_map["engineering_manager"] = mid
            if dept_name == "Human Resources" and "hr" not in demo_accounts_map:
                demo_accounts_map["hr"] = mid
            if dept_name == "Finance and Administration" and "finance" not in demo_accounts_map:
                demo_accounts_map["finance"] = mid

        # Project Managers
        pm_ids: list[str] = []
        for idx in range(bp["pms"]):
            pmid = add_employee(dept_name, "Project Manager", mgr_ids[idx % len(mgr_ids)], canonical_head_id, locs[idx % len(locs)], skills)
            pm_ids.append(pmid)
            roles_idx["Project Manager"].append(pmid)
            created += 1

        # Technical Leads / Security Architects
        tl_title = bp.get("tech_lead_title", "Technical Lead")
        tl_parents = pm_ids if pm_ids else mgr_ids
        tech_lead_ids: list[str] = []
        for idx in range(bp["tech_leads"]):
            tlid = add_employee(dept_name, tl_title, tl_parents[idx % len(tl_parents)], canonical_head_id, locs[idx % len(locs)], skills)
            tech_lead_ids.append(tlid)
            roles_idx[tl_title].append(tlid)
            created += 1

        # Team Leads / HR Business Partners / Senior Financial Analysts
        lead_title = bp.get("lead_title", "Team Lead")
        lead_parents = tech_lead_ids if tech_lead_ids else mgr_ids
        team_lead_ids: list[str] = []
        for idx in range(bp["team_leads"]):
            lid = add_employee(dept_name, lead_title, lead_parents[idx % len(lead_parents)], canonical_head_id, locs[idx % len(locs)], skills)
            team_lead_ids.append(lid)
            roles_idx[lead_title].append(lid)
            created += 1

        # Individual Contributors (including Interns)
        remaining = bp["total"] - created
        ic_choices = [item[0] for item in bp["ic_weights"]]
        ic_probs = [item[1] for item in bp["ic_weights"]]
        ic_parents = team_lead_ids if team_lead_ids else mgr_ids

        for idx in range(remaining):
            if emp_counter == 102:
                ic_desig = "Senior Software Engineer"
            elif emp_counter == 105:
                ic_desig = "Software Engineer"
            else:
                ic_desig = rng.choices(ic_choices, weights=ic_probs, k=1)[0]
            ic_loc = rng.choices(OFFICE_LOCATIONS, weights=OFFICE_WEIGHTS, k=1)[0]
            ic_id = add_employee(dept_name, ic_desig, ic_parents[idx % len(ic_parents)], canonical_head_id, ic_loc, skills)
            roles_idx[ic_desig].append(ic_id)

        departments_json.append(
            {
                "dept_id": bp["dept_id"],
                "name": dept_name,
                "head_id": canonical_head_id,
                "head_name": emp_by_id[canonical_head_id]["name"],
                "head_designation": emp_by_id[canonical_head_id]["designation"],
                "reports_to_exec": f"{emp_by_id[exec_parent]['designation']} ({emp_by_id[exec_parent]['name']})",
                "employee_count": bp["total"],
                "primary_locations": locs,
                "responsibilities": bp["responsibilities"],
                "associated_projects": bp["projects"],
                "key_skills": skills,
            }
        )

    assert len(employees) == 1500, f"Expected 1500 employees, got {len(employees)}"
    assert "EMP102" in emp_by_id and "EMP105" in emp_by_id

    for rec in employees:
        mgr_id = rec["reporting_manager_id"]
        if mgr_id and mgr_id in emp_by_id:
            mgr = emp_by_id[mgr_id]
            rec["reporting_manager_name"] = mgr["name"]
            rec["reporting_manager_designation"] = mgr["designation"]
            mgr["direct_reports"].append(rec["emp_id"])

        dh_id = rec["department_head_id"]
        if dh_id and dh_id in emp_by_id:
            dh = emp_by_id[dh_id]
            rec["department_head_name"] = dh["name"]
            rec["department_head_designation"] = dh["designation"]

    for rec in employees:
        rec["higher_authorities"] = _build_hierarchy_chain(rec["emp_id"], emp_by_id)

    # 3. Projects & Cross-Functional Teams
    projects_json: list[dict[str, Any]] = []
    teams_json: list[dict[str, Any]] = []
    project_rows: list[tuple[Any, ...]] = []
    assignment_rows: list[tuple[Any, ...]] = []

    used_pms: set[str] = set()
    used_tls: set[str] = set()
    used_leads: set[str] = set()

    def pick_leader(dept_name: str, role: str, used_set: set[str]) -> str:
        candidates = dept_roles_index[dept_name].get(role, [])
        for cid in candidates:
            if cid not in used_set:
                used_set.add(cid)
                return cid
        return candidates[0]

    for p_idx, p_bp in enumerate(PROJECT_BLUEPRINTS):
        pid = p_bp["project_id"]
        primary_dept = p_bp["primary_dept"]

        if pid == "VISTA-AI":
            e102 = emp_by_id["EMP102"]
            team_lead_id = e102["reporting_manager_id"] or pick_leader(primary_dept, "Team Lead", used_leads)
            tech_lead_id = emp_by_id[team_lead_id]["reporting_manager_id"] or pick_leader(primary_dept, "Technical Lead", used_tls)
            pm_id = emp_by_id[tech_lead_id]["reporting_manager_id"] or pick_leader(primary_dept, "Project Manager", used_pms)
            used_leads.add(team_lead_id)
            used_tls.add(tech_lead_id)
            used_pms.add(pm_id)
            demo_accounts_map["team_lead"] = team_lead_id
            demo_accounts_map["technical_lead"] = tech_lead_id
            demo_accounts_map["project_manager"] = pm_id
        else:
            pm_id = pick_leader(primary_dept, "Project Manager", used_pms)
            tl_role = "Security Architect" if primary_dept == "Cybersecurity" else "Technical Lead"
            tech_lead_id = pick_leader(primary_dept, tl_role, used_tls)
            team_lead_id = pick_leader(primary_dept, "Team Lead", used_leads)

        dept_head_id = emp_by_id[pm_id]["department_head_id"]
        exec_sponsor_id = cto_id

        squad_members: list[dict[str, Any]] = []
        squad_emp_ids: set[str] = set()

        def add_member_to_project(eid: str, proj_role: str, proj_lead: str, responsibility: str) -> None:
            if eid in squad_emp_ids:
                return
            squad_emp_ids.add(eid)
            emp = emp_by_id[eid]
            if pid not in emp["current_projects"]:
                emp["current_projects"].append(pid)
            squad_members.append(
                {
                    "emp_id": eid,
                    "name": emp["name"],
                    "designation": emp["designation"],
                    "department": emp["department"],
                    "office_location": emp["office_location"],
                    "reporting_manager_id": emp["reporting_manager_id"],
                    "reporting_manager_name": emp["reporting_manager_name"],
                    "project_lead_id": proj_lead,
                    "project_lead_name": emp_by_id[proj_lead]["name"],
                    "project_role": proj_role,
                    "responsibility": responsibility,
                }
            )
            assignment_rows.append((pid, eid, proj_role, proj_lead, responsibility))

        add_member_to_project(pm_id, "Project Manager", exec_sponsor_id, "End-to-end delivery planning, client stakeholder management, and milestone governance.")
        add_member_to_project(tech_lead_id, "Technical Lead", pm_id, "System architecture, technical design reviews, and cross-squad integration standards.")
        add_member_to_project(team_lead_id, "Team Lead", tech_lead_id, "Daily sprint execution, code quality, and engineering task coordination.")

        for dr_id in emp_by_id[team_lead_id]["direct_reports"][:8]:
            dr = emp_by_id[dr_id]
            resp = f"Core {primary_dept} feature implementation, unit testing, and code reviews for {pid}."
            add_member_to_project(dr_id, dr["designation"], team_lead_id, resp)

        if pid == "VISTA-AI" and "EMP102" not in squad_emp_ids:
            add_member_to_project("EMP102", "Senior Software Engineer", team_lead_id, "RAG retrieval optimization and LLM integration for VISTA-AI.")
        if pid == "VISTA-AI" and "EMP105" not in squad_emp_ids:
            add_member_to_project("EMP105", "Software Engineer", team_lead_id, "Backend FastAPI endpoints and ingestion connectors for VISTA-AI.")

        for s_idx, s_dept in enumerate(p_bp["supporting_depts"]):
            s_pool = (
                dept_roles_index[s_dept].get("Senior Software Engineer", [])
                + dept_roles_index[s_dept].get("Software Engineer", [])
                + dept_roles_index[s_dept].get("Senior Security Engineer", [])
                + dept_roles_index[s_dept].get("HR Business Partner", [])
                + dept_roles_index[s_dept].get("Senior Financial Analyst", [])
            )
            picked = 0
            start_offset = (p_idx * 5 + s_idx * 3) % max(1, len(s_pool))
            for step in range(len(s_pool)):
                cand_id = s_pool[(start_offset + step) % len(s_pool)]
                if cand_id not in squad_emp_ids:
                    cand = emp_by_id[cand_id]
                    if s_dept == "Quality Assurance":
                        p_role = "QA Automation Lead" if "Senior" in cand["designation"] else "QA Engineer"
                        resp = f"Automated test suites, regression certification, and release quality gates for {pid}."
                    elif s_dept == "DevOps":
                        p_role = "DevOps & SRE Engineer"
                        resp = f"CI/CD pipelines, Kubernetes deployment automation, and observability for {pid}."
                    elif s_dept == "Cybersecurity":
                        p_role = "Security Architect" if "Senior" in cand["designation"] else "AppSec Engineer"
                        resp = f"Threat modeling, RBAC/zero-trust controls, and vulnerability remediation for {pid}."
                    elif s_dept == "Data Engineering":
                        p_role = "Data Pipeline Engineer"
                        resp = f"ETL/streaming ingestion, schema governance, and analytical pipelines for {pid}."
                    else:
                        p_role = f"{s_dept} Specialist"
                        resp = f"Domain integration and compliance alignment for {pid}."
                    add_member_to_project(cand_id, p_role, tech_lead_id, resp)
                    picked += 1
                    if picked >= 2:
                        break

        proj_record = {
            "project_id": pid,
            "name": p_bp["name"],
            "short_name": p_bp["short_name"],
            "description": p_bp["description"],
            "business_domain": p_bp["business_domain"],
            "client_name": p_bp["client_name"],
            "technology_stack": p_bp["technology_stack"],
            "primary_department": primary_dept,
            "project_manager": {"emp_id": pm_id, "name": emp_by_id[pm_id]["name"], "designation": emp_by_id[pm_id]["designation"], "department": emp_by_id[pm_id]["department"]},
            "technical_lead": {"emp_id": tech_lead_id, "name": emp_by_id[tech_lead_id]["name"], "designation": emp_by_id[tech_lead_id]["designation"], "department": emp_by_id[tech_lead_id]["department"]},
            "team_lead": {"emp_id": team_lead_id, "name": emp_by_id[team_lead_id]["name"], "designation": emp_by_id[team_lead_id]["designation"], "department": emp_by_id[team_lead_id]["department"]},
            "highest_authority": {
                "ceo": {"emp_id": ceo_id, "name": emp_by_id[ceo_id]["name"], "designation": "CEO"},
                "cto": {"emp_id": cto_id, "name": emp_by_id[cto_id]["name"], "designation": "CTO"},
                "department_head": {"emp_id": dept_head_id, "name": emp_by_id[dept_head_id]["name"], "designation": emp_by_id[dept_head_id]["designation"]},
            },
            "start_date": p_bp["start_date"],
            "end_date": p_bp["end_date"],
            "status": p_bp["status"],
            "dependencies": p_bp["dependencies"],
            "team_members": squad_members,
        }
        projects_json.append(proj_record)
        teams_json.append(
            {
                "team_id": f"TEAM-{pid}",
                "project_id": pid,
                "project_name": p_bp["name"],
                "project_manager_id": pm_id,
                "technical_lead_id": tech_lead_id,
                "team_lead_id": team_lead_id,
                "member_count": len(squad_members),
                "members": squad_members,
            }
        )
        project_rows.append(
            (
                pid,
                p_bp["name"],
                p_bp["short_name"],
                p_bp["description"],
                p_bp["business_domain"],
                p_bp["client_name"],
                json.dumps(p_bp["technology_stack"]),
                pm_id,
                tech_lead_id,
                team_lead_id,
                cto_id,
                p_bp["start_date"],
                p_bp["end_date"],
                p_bp["status"],
                json.dumps(p_bp["dependencies"]),
            )
        )

    dept_default_projects = {bp["name"]: bp["projects"] for bp in DEPARTMENT_BLUEPRINTS}
    dept_default_projects["Executive Leadership"] = [p["project_id"] for p in PROJECT_BLUEPRINTS]
    for rec in employees:
        if not rec["current_projects"]:
            rec["current_projects"] = [rng.choice(dept_default_projects.get(rec["department"], ["NEXUS-ERP"]))]

    band_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in employees:
        band_groups[rec["designation"]].append(rec)

    designation_bands_rows: list[tuple[Any, ...]] = []
    designation_bands_json: list[dict[str, Any]] = []
    for desig, spec in DESIGNATION_SPECS.items():
        group = band_groups.get(desig, [])
        if not group:
            continue
        ctcs = [g["ctc_lpa"] for g in group]
        avg_ctc = round(sum(ctcs) / len(ctcs), 2)
        min_ctc = round(min(ctcs), 2)
        max_ctc = round(max(ctcs), 2)
        exp_str = f"{spec['exp'][0]} - {spec['exp'][1]} years"
        designation_bands_rows.append((desig, spec["level"], min_ctc, max_ctc, avg_ctc, exp_str))
        designation_bands_json.append(
            {
                "designation": desig,
                "level_order": spec["level"],
                "headcount": len(group),
                "min_ctc_lpa": min_ctc,
                "max_ctc_lpa": max_ctc,
                "avg_ctc_lpa": avg_ctc,
                "typical_experience": exp_str,
            }
        )

    demo_users = [
        ("demo_employee", "EMP102", "employee", "Emp@1234"),
        ("demo_team_lead", demo_accounts_map["team_lead"], "team_lead", "Lead@1234"),
        ("demo_tech_lead", demo_accounts_map["technical_lead"], "technical_lead", "Tech@1234"),
        ("demo_pm", demo_accounts_map["project_manager"], "project_manager", "Pm@1234"),
        ("demo_manager", demo_accounts_map["engineering_manager"], "manager", "Mgr@1234"),
        ("demo_dept_head", demo_accounts_map["department_head"], "department_head", "Head@1234"),
        ("demo_hr", demo_accounts_map["hr"], "hr", "Hr@1234"),
        ("demo_finance", demo_accounts_map["finance"], "finance", "Fin@1234"),
        ("demo_director", demo_accounts_map["director"], "director", "Dir@1234"),
        ("demo_cto", demo_accounts_map["cto"], "cto", "Cto@1234"),
        ("demo_ceo", demo_accounts_map["ceo"], "ceo", "Ceo@1234"),
    ]
    users_rows = [
        (username, emp_id, role, hash_password(password))
        for username, emp_id, role, password in demo_users
    ]

    employees_rows = [
        (
            r["emp_id"],
            r["name"],
            r["department"],
            r["designation"],
            r["designation"],
            r["system_role"],
            r["reporting_manager_id"],
            r["department_head_id"],
            r["email"],
            r["_pii"]["phone"],
            r["_pii"]["aadhaar"],
            r["_pii"]["pan"],
            r["_pii"]["ifsc"],
            r["experience_years"],
            r["ctc_lpa"],
            r["joining_date"],
            r["office_location"],
            json.dumps(r["skills"]),
            json.dumps(r["current_projects"]),
        )
        for r in employees
    ]
    dept_rows = [
        (
            d["dept_id"],
            d["name"],
            d["head_id"],
            d["reports_to_exec"],
            d["employee_count"],
            json.dumps(d["primary_locations"]),
            d["responsibilities"],
            json.dumps(d["associated_projects"]),
            json.dumps(d["key_skills"]),
        )
        for d in departments_json
    ]

    with sqlite3.connect(db_path) as conn:
        init_schema(conn)
        conn.executemany(
            """
            INSERT INTO employees (
                emp_id, name, dept, role, designation, system_role, manager_id, department_head_id,
                email, phone, aadhaar, pan, ifsc, experience_years, ctc_lpa,
                joining_date, office_location, skills, current_projects
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            employees_rows,
        )
        conn.executemany(
            """
            INSERT INTO departments (
                dept_id, name, head_id, reports_to_exec, employee_count,
                primary_locations, responsibilities, associated_projects, key_skills
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            dept_rows,
        )
        conn.executemany(
            """
            INSERT INTO projects (
                project_id, name, short_name, description, business_domain, client_name,
                technology_stack, project_manager_id, technical_lead_id, team_lead_id,
                executive_sponsor_id, start_date, end_date, status, dependencies
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            project_rows,
        )
        conn.executemany(
            """
            INSERT INTO project_assignments (
                project_id, emp_id, project_role, project_lead_id, responsibility
            ) VALUES (?, ?, ?, ?, ?)
            """,
            assignment_rows,
        )
        conn.executemany(
            """
            INSERT INTO designation_bands (
                designation, level_order, min_ctc_lpa, max_ctc_lpa, avg_ctc_lpa, typical_experience
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            designation_bands_rows,
        )
        conn.executemany("INSERT INTO payroll (emp_id, ctc, basic, bank_acct) VALUES (?, ?, ?, ?)", payroll_rows)
        conn.executemany("INSERT INTO leave_balance (emp_id, casual, sick, earned) VALUES (?, ?, ?, ?)", leave_rows)
        conn.executemany("INSERT INTO performance (emp_id, year, rating, notes) VALUES (?, ?, ?, ?)", performance_rows)
        conn.executemany("INSERT INTO users (username, emp_id, role, password_hash) VALUES (?, ?, ?, ?)", users_rows)
        conn.commit()

    public_employees = [{k: v for k, v in rec.items() if k != "_pii"} for rec in employees]

    company_profile = {
        "company_name": "Vistara Tech Solutions Pvt. Ltd.",
        "short_name": "Vistara Tech Solutions",
        "industry": "Information Technology and IT Services",
        "founded_year": 2016,
        "headquarters": "Bengaluru, Karnataka, India",
        "other_offices": ["Hyderabad", "Chennai", "Pune", "Mumbai", "Delhi"],
        "total_employees": len(public_employees),
        "total_departments": len(departments_json) - 1,
        "total_projects": len(projects_json),
        "business_areas": [
            "Artificial Intelligence",
            "Software Development",
            "Cloud Computing",
            "Cybersecurity",
            "Data Engineering",
            "Enterprise Solutions",
        ],
        "executive_leadership": {
            "CEO": {"emp_id": ceo_id, "name": emp_by_id[ceo_id]["name"], "email": emp_by_id[ceo_id]["email"], "office": "Bengaluru"},
            "CTO": {"emp_id": cto_id, "name": emp_by_id[cto_id]["name"], "email": emp_by_id[cto_id]["email"], "office": "Bengaluru"},
            "COO": {"emp_id": coo_id, "name": emp_by_id[coo_id]["name"], "email": emp_by_id[coo_id]["email"], "office": "Bengaluru"},
        },
        "hierarchy_levels": [
            "CEO",
            "CTO / COO",
            "EVP",
            "SVP",
            "VP",
            "Director",
            "Department Head",
            "Engineering Manager",
            "Project Manager",
            "Technical Lead",
            "Team Lead",
            "Senior Software Engineer",
            "Software Engineer",
            "Associate Software Engineer",
            "Intern",
        ],
        "designation_ctc_bands_lpa": designation_bands_json,
    }

    hierarchy_records = [
        {
            "emp_id": r["emp_id"],
            "name": r["name"],
            "designation": r["designation"],
            "department": r["department"],
            "office_location": r["office_location"],
            "immediate_manager": (
                {
                    "emp_id": r["reporting_manager_id"],
                    "name": r["reporting_manager_name"],
                    "designation": r["reporting_manager_designation"],
                }
                if r["reporting_manager_id"]
                else None
            ),
            "higher_authorities": r["higher_authorities"],
            "department_head": {
                "emp_id": r["department_head_id"],
                "name": r["department_head_name"],
                "designation": r["department_head_designation"],
            },
            "direct_reports": r["direct_reports"],
            "direct_reports_count": len(r["direct_reports"]),
        }
        for r in public_employees
    ]

    (out_dir / "company_profile.json").write_text(json.dumps(company_profile, indent=2), encoding="utf-8")
    (out_dir / "departments.json").write_text(json.dumps(departments_json, indent=2), encoding="utf-8")
    (out_dir / "projects.json").write_text(json.dumps(projects_json, indent=2), encoding="utf-8")
    (out_dir / "teams.json").write_text(json.dumps(teams_json, indent=2), encoding="utf-8")
    (out_dir / "organizational_hierarchy.json").write_text(
        json.dumps({"levels": company_profile["hierarchy_levels"], "employees": hierarchy_records}, indent=2),
        encoding="utf-8",
    )
    (out_dir / "employees.json").write_text(json.dumps(public_employees, indent=2), encoding="utf-8")

    # Export root employee_role_mapping.json as single source of truth
    role_mapping = {
        "company": "Vistara Tech Solutions Pvt. Ltd.",
        "total_employees": len(public_employees),
        "employees": [
            {
                "emp_id": r["emp_id"],
                "name": r["name"],
                "designation": r["designation"],
                "department": r["department"],
                "system_role": r["system_role"],
                "reporting_manager_id": r["reporting_manager_id"],
                "reporting_manager_name": r["reporting_manager_name"],
                "department_head_id": r["department_head_id"],
                "current_projects": r["current_projects"],
            }
            for r in public_employees
        ],
    }
    (PROJECT_ROOT / "employee_role_mapping.json").write_text(json.dumps(role_mapping, indent=2), encoding="utf-8")

    # Generate PDFs
    policy_sections: list[tuple[str, list[str]]] = [
        (
            "1. Corporate Profile - Vistara Tech Solutions Pvt. Ltd.",
            [
                "Vistara Tech Solutions Pvt. Ltd. is an Indian Information Technology and IT Services enterprise headquartered in Bengaluru, Karnataka, India, with delivery centers in Hyderabad, Chennai, Pune, Mumbai, and Delhi.",
                f"Total workforce: 1,500 full-time employees across 9 operational departments and Executive Leadership. Executive Leadership: CEO is {emp_by_id[ceo_id]['name']} ({ceo_id}), CTO is {emp_by_id[cto_id]['name']} ({cto_id}), and COO is {emp_by_id[coo_id]['name']} ({coo_id}).",
            ],
        ),
        (
            "2. Compensation Bands by Designation (CTC in LPA)",
            [
                f"{b['designation']}: CTC ranges from {b['min_ctc_lpa']} LPA to {b['max_ctc_lpa']} LPA (average {b['avg_ctc_lpa']} LPA), typical experience {b['typical_experience']} across {b['headcount']} employees."
                for b in designation_bands_json
            ],
        ),
    ]
    for md_path in sorted(POLICIES_DIR.glob("*.md")):
        raw_md = md_path.read_text(encoding="utf-8")
        body = raw_md.split("---", 2)[-1].strip() if raw_md.startswith("---") else raw_md
        if md_path.stem == "payroll_policy":
            policy_sections.append(
                (
                    "HR Policy Summary: Payroll Governance",
                    [
                        "Detailed payroll registers, individual CTC breakdowns, TDS declarations, and bank disbursement controls are classified as Confidential HR/Finance records governed by role-based access control."
                    ],
                )
            )
        else:
            policy_sections.append((f"HR Policy: {md_path.stem.replace('_', ' ').title()}", [body]))

    write_text_pdf(
        out_dir / "company_policies.pdf",
        "Vistara Tech Solutions Pvt. Ltd. - Corporate Handbook & Policies",
        policy_sections,
    )

    project_sections: list[tuple[str, list[str]]] = [
        (
            "Vistara Tech Solutions - Enterprise Project Portfolio",
            [
                "This document describes active and completed client delivery programs, project leadership, cross-functional squad structures, technology stacks, and inter-project dependencies at Vistara Tech Solutions Pvt. Ltd."
            ],
        )
    ]
    for p in projects_json:
        pm = p["project_manager"]
        tl = p["technical_lead"]
        lead = p["team_lead"]
        ha = p["highest_authority"]
        member_lines = [
            f"- {m['emp_id']} {m['name']} ({m['designation']}, {m['department']}) | Project Role: {m['project_role']} | Project Lead: {m['project_lead_name']} ({m['project_lead_id']}) | Reporting Manager: {m['reporting_manager_name']} ({m['reporting_manager_id']}) | Responsibility: {m['responsibility']}"
            for m in p["team_members"]
        ]
        project_sections.append(
            (
                f"Project {p['project_id']}: {p['name']}",
                [
                    f"Client: {p['client_name']} | Business Domain: {p['business_domain']} | Status: {p['status']}",
                    f"Timeline: {p['start_date']} to {p['end_date']} | Primary Department: {p['primary_department']}",
                    f"Description: {p['description']}",
                    f"Technology Stack: {', '.join(p['technology_stack'])}",
                    f"Dependencies: {', '.join(p['dependencies'])}",
                    f"Leadership: Project Manager is {pm['name']} ({pm['emp_id']}); Technical Lead is {tl['name']} ({tl['emp_id']}); Team Lead is {lead['name']} ({lead['emp_id']}).",
                    f"Highest Authority: Department Head {ha['department_head']['name']} ({ha['department_head']['emp_id']}, {ha['department_head']['designation']}), reporting to CTO {ha['cto']['name']} ({ha['cto']['emp_id']}) and CEO {ha['ceo']['name']} ({ha['ceo']['emp_id']}).",
                    "Team Members & Responsibilities:",
                    *member_lines,
                ],
            )
        )

    write_text_pdf(
        out_dir / "project_documentation.pdf",
        "Vistara Tech Solutions Pvt. Ltd. - Project Portfolio & Technical Documentation",
        project_sections,
    )

    return {
        "db_path": str(db_path),
        "vistara_dir": str(out_dir),
        "total_employees": len(employees),
        "departments": len(departments_json),
        "projects": len(projects_json),
        "demo_users": demo_users,
    }


def main() -> None:
    summary = generate_all_data()
    print(f"Database created at: {summary['db_path']}")
    print(f"Corporate files exported to: {summary['vistara_dir']}")
    print(f"Total employees: {summary['total_employees']} | Departments: {summary['departments']} | Projects: {summary['projects']}")
    print("Demo accounts:")
    for username, emp_id, role, password in summary["demo_users"]:
        print(f"  - {username:<16} emp_id={emp_id:<7} role={role:<16} password={password}")


if __name__ == "__main__":
    main()
