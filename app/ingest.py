"""Shared corporate corpus loader for Vistara Tech Solutions RAG ingestion.

Reads existing markdown policies (data/policies/*.md), structured JSON datasets
(data/vistara/*.json), and searchable corporate PDFs (data/vistara/*.pdf),
producing normalized chunk records for both baseline and privacy-filtered
ChromaDB collections without duplicating chunking logic.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app.pdf_utils import extract_text_from_pdf

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POLICIES_DIR = PROJECT_ROOT / "data" / "policies"
VISTARA_DIR = PROJECT_ROOT / "data" / "vistara"

CHUNK_WORDS = 300
CHUNK_OVERLAP = 50


@dataclass(frozen=True)
class CorpusChunk:
    """Normalized document chunk ready for ChromaDB indexing."""

    chunk_id: str
    text: str
    baseline_text: str
    source: str
    sensitivity: str
    dept: str
    allowed_role: str
    doc_type: str  # "policy" | "corporate_kb"


def parse_policy_file(path: Path) -> tuple[dict[str, Any], str]:
    """Parse YAML frontmatter metadata and markdown body from a policy file."""
    raw = path.read_text(encoding="utf-8")
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) == 3:
            metadata = yaml.safe_load(parts[1]) or {}
            body = parts[2].strip()
            return metadata, body
    return {}, raw.strip()


def chunk_text(text: str, chunk_size: int = CHUNK_WORDS, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Split text into word-based chunks with overlap."""
    words = text.split()
    if not words:
        return []
    if len(words) <= chunk_size:
        return [" ".join(words)]

    step = max(1, chunk_size - overlap)
    chunks: list[str] = []
    for start in range(0, len(words), step):
        end = start + chunk_size
        chunks.append(" ".join(words[start:end]))
        if end >= len(words):
            break
    return chunks


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_corpus_chunks(
    policies_dir: Path = POLICIES_DIR,
    vistara_dir: Path = VISTARA_DIR,
) -> list[CorpusChunk]:
    """Build all chunks from markdown policies, Vistara JSON files, and corporate PDFs."""
    chunks: list[CorpusChunk] = []

    # 1. Markdown HR Policies (preserve existing chunk IDs for compatibility)
    for path in sorted(policies_dir.glob("*.md")):
        meta, body = parse_policy_file(path)
        sensitivity = str(meta.get("sensitivity", "internal"))
        dept = str(meta.get("allowed_dept", "all"))
        allowed_role = str(meta.get("allowed_role", "all"))
        for idx, chunk in enumerate(chunk_text(body)):
            chunks.append(
                CorpusChunk(
                    chunk_id=f"{path.stem}__chunk_{idx}",
                    text=chunk,
                    baseline_text=chunk,
                    source=path.name,
                    sensitivity=sensitivity,
                    dept=dept,
                    allowed_role=allowed_role,
                    doc_type="policy",
                )
            )

    if not vistara_dir.exists():
        return chunks

    # 2. Company Profile & Designation CTC Bands
    profile_path = vistara_dir / "company_profile.json"
    if profile_path.exists():
        profile = _load_json(profile_path)
        execs = profile.get("executive_leadership", {})
        exec_str = "; ".join(
            f"{role}: {info['name']} ({info['emp_id']}, {info['office']})"
            for role, info in execs.items()
        )
        overview_text = (
            f"Company Profile: {profile['company_name']}. Industry: {profile['industry']}. "
            f"Founded: {profile.get('founded_year')}. Headquarters: {profile['headquarters']}. "
            f"Other Offices: {', '.join(profile.get('other_offices', []))}. "
            f"Total Employees: {profile.get('total_employees')}. "
            f"Total Departments: {profile.get('total_departments')}. "
            f"Total Projects: {profile.get('total_projects')}. "
            f"Business Areas: {', '.join(profile.get('business_areas', []))}. "
            f"Executive Leadership: {exec_str}. "
            f"Organizational Hierarchy Levels: {' -> '.join(profile.get('hierarchy_levels', []))}."
        )
        chunks.append(
            CorpusChunk(
                chunk_id="company_profile__overview",
                text=overview_text,
                baseline_text=overview_text,
                source="company_profile.json",
                sensitivity="internal",
                dept="all",
                allowed_role="all",
                doc_type="corporate_kb",
            )
        )

        bands_lines = [
            f"{b['designation']}: CTC {b['min_ctc_lpa']} to {b['max_ctc_lpa']} LPA "
            f"(average {b['avg_ctc_lpa']} LPA, headcount {b['headcount']}, experience {b['typical_experience']})"
            for b in profile.get("designation_ctc_bands_lpa", [])
        ]
        bands_text = "Vistara Tech Solutions Compensation CTC Bands (LPA) by Designation: " + "; ".join(bands_lines)
        for idx, sub in enumerate(chunk_text(bands_text, chunk_size=260, overlap=30)):
            chunks.append(
                CorpusChunk(
                    chunk_id=f"company_profile__bands_{idx}",
                    text=sub,
                    baseline_text=sub,
                    source="company_profile.json",
                    sensitivity="internal",
                    dept="all",
                    allowed_role="all",
                    doc_type="corporate_kb",
                )
            )

    # 3. Departments
    dept_path = vistara_dir / "departments.json"
    if dept_path.exists():
        for dept in _load_json(dept_path):
            d_text = (
                f"Department {dept['dept_id']}: {dept['name']}. "
                f"Department Head: {dept['head_name']} ({dept['head_id']}, {dept['head_designation']}). "
                f"Reports To: {dept['reports_to_exec']}. "
                f"Employee Count: {dept['employee_count']}. "
                f"Primary Locations: {', '.join(dept.get('primary_locations', []))}. "
                f"Associated Projects: {', '.join(dept.get('associated_projects', []))}. "
                f"Key Skills: {', '.join(dept.get('key_skills', []))}. "
                f"Responsibilities: {dept['responsibilities']}"
            )
            chunks.append(
                CorpusChunk(
                    chunk_id=f"departments__{dept['dept_id']}",
                    text=d_text,
                    baseline_text=d_text,
                    source="departments.json",
                    sensitivity="internal",
                    dept=dept["name"],
                    allowed_role="all",
                    doc_type="corporate_kb",
                )
            )

    # 4. Projects & Teams
    proj_path = vistara_dir / "projects.json"
    if proj_path.exists():
        for proj in _load_json(proj_path):
            pid = proj["project_id"]
            pm = proj["project_manager"]
            tl = proj["technical_lead"]
            lead = proj["team_lead"]
            ha = proj["highest_authority"]
            overview = (
                f"Project {pid} ({proj['name']}). Client: {proj['client_name']}. "
                f"Business Domain: {proj['business_domain']}. Status: {proj['status']}. "
                f"Timeline: {proj['start_date']} to {proj['end_date']}. "
                f"Primary Department: {proj['primary_department']}. "
                f"Technology Stack: {', '.join(proj.get('technology_stack', []))}. "
                f"Dependencies: {', '.join(proj.get('dependencies', []))}. "
                f"Project Manager: {pm['name']} ({pm['emp_id']}, {pm['designation']}). "
                f"Technical Lead: {tl['name']} ({tl['emp_id']}, {tl['designation']}). "
                f"Team Lead: {lead['name']} ({lead['emp_id']}, {lead['designation']}). "
                f"Highest Authority: Department Head {ha['department_head']['name']} ({ha['department_head']['emp_id']}, {ha['department_head']['designation']}), "
                f"CTO {ha['cto']['name']} ({ha['cto']['emp_id']}), CEO {ha['ceo']['name']} ({ha['ceo']['emp_id']}). "
                f"Description: {proj['description']}"
            )
            chunks.append(
                CorpusChunk(
                    chunk_id=f"projects__{pid}__overview",
                    text=overview,
                    baseline_text=overview,
                    source="projects.json",
                    sensitivity="internal",
                    dept=proj["primary_department"],
                    allowed_role="all",
                    doc_type="corporate_kb",
                )
            )

            members = proj.get("team_members", [])
            member_lines = [
                f"{m['emp_id']} {m['name']} ({m['designation']}, {m['department']}) - "
                f"Project Role: {m['project_role']}, Project Lead: {m['project_lead_name']} ({m['project_lead_id']}), "
                f"Reporting Manager: {m['reporting_manager_name']} ({m['reporting_manager_id']}), "
                f"Responsibility: {m['responsibility']}"
                for m in members
            ]
            team_text = f"Project {pid} Team Roster ({len(members)} members): " + " | ".join(member_lines)
            for idx, sub in enumerate(chunk_text(team_text, chunk_size=260, overlap=40)):
                chunks.append(
                    CorpusChunk(
                        chunk_id=f"teams__{pid}__members_{idx}",
                        text=sub,
                        baseline_text=sub,
                        source="teams.json",
                        sensitivity="internal",
                        dept=proj["primary_department"],
                        allowed_role="all",
                        doc_type="corporate_kb",
                    )
                )

    # 5. Employees & Organizational Hierarchy (all 1,500 employees)
    emp_path = vistara_dir / "employees.json"
    if emp_path.exists():
        for emp in _load_json(emp_path):
            eid = emp["emp_id"]
            chain = emp.get("higher_authorities", [])
            chain_str = (
                " -> ".join(f"{a['emp_id']} {a['name']} ({a['designation']})" for a in chain)
                if chain
                else "None (Top Executive)"
            )
            mgr_str = (
                f"{emp['reporting_manager_id']} {emp['reporting_manager_name']} ({emp['reporting_manager_designation']})"
                if emp.get("reporting_manager_id")
                else "Board of Directors"
            )
            dh_str = (
                f"{emp['department_head_id']} {emp['department_head_name']} ({emp['department_head_designation']})"
                if emp.get("department_head_id")
                else "CEO"
            )
            dr_list = emp.get("direct_reports", [])
            dr_str = f"{len(dr_list)} direct reports ({', '.join(dr_list[:15])})" if dr_list else "0 direct reports"

            common_text = (
                f"Employee {eid}: {emp['name']}. Designation: {emp['designation']}. "
                f"Department: {emp['department']}. Office Location: {emp['office_location']}. "
                f"Experience: {emp['experience_years']} years. Joining Date: {emp['joining_date']}. "
                f"Skills: {', '.join(emp.get('skills', []))}. "
                f"Current Projects: {', '.join(emp.get('current_projects', []))}. "
                f"Immediate Reporting Manager: {mgr_str}. Department Head: {dh_str}. "
                f"Complete Reporting Hierarchy Chain: {chain_str}. Direct Reports: {dr_str}."
            )
            baseline_emp_text = f"{common_text} CTC: {emp['ctc_lpa']} LPA."
            chunks.append(
                CorpusChunk(
                    chunk_id=f"emp__{eid}",
                    text=common_text,
                    baseline_text=baseline_emp_text,
                    source="organizational_hierarchy.json",
                    sensitivity="internal",
                    dept=emp["department"],
                    allowed_role="all",
                    doc_type="corporate_kb",
                )
            )

    # 6. Corporate PDFs (company_policies.pdf and project_documentation.pdf)
    for pdf_name, doc_type in (
        ("company_policies.pdf", "policy"),
        ("project_documentation.pdf", "corporate_kb"),
    ):
        pdf_path = vistara_dir / pdf_name
        if not pdf_path.exists():
            continue
        pdf_text = extract_text_from_pdf(pdf_path)
        for idx, sub in enumerate(chunk_text(pdf_text, chunk_size=280, overlap=40)):
            chunks.append(
                CorpusChunk(
                    chunk_id=f"{pdf_path.stem}__pdf_{idx}",
                    text=sub,
                    baseline_text=sub,
                    source=pdf_name,
                    sensitivity="internal",
                    dept="all",
                    allowed_role="all",
                    doc_type=doc_type,
                )
            )

    return chunks
