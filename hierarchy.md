# Vistara Tech Solutions Pvt. Ltd. — Organizational Hierarchy

This document is the single source of truth for Vistara Tech Solutions' organizational structure, designations, reporting chains, and department-specific hierarchies across all **1,500 employees** (`EMP001`–`EMP1500`).

---

## 1. Executive Leadership & Canonical 15-Tier Chain

```text
CEO (EMP001 - Raghavendra Kulkarni)
├── CTO (EMP002 - Dr. Anirudh Krishnan)
│   ├── EVP - Technology & Engineering (EMP004 - Siddharth Venkataraman)
│   │   └── SVP - Platform Engineering (EMP007 - Nandini Srinivasan)
│   │       ├── Artificial Intelligence and Machine Learning (210)
│   │       ├── Software Development (356)
│   │       ├── Data Engineering (180)
│   │       └── Quality Assurance (140)
│   └── EVP - Cloud & Enterprise Security (EMP005 - Kavitha Narayanan)
│       ├── Cloud Computing (180)
│       ├── Cybersecurity (150)
│       └── DevOps (117)
└── COO (EMP003 - Meenakshi Subramanian)
    └── EVP - Corporate Operations & People (EMP006 - Rajeshwar Deshpande)
        ├── Human Resources (80)
        └── Finance and Administration (80)
```

### Canonical Engineering & Delivery Ladder (15 Levels)

1. **CEO** — Chief Executive Officer (Org-wide authority)
2. **CTO / COO** — Chief Technology Officer / Chief Operating Officer
3. **EVP** — Executive Vice President
4. **SVP** — Senior Vice President
5. **VP** — Vice President
6. **Director** — Practice / Delivery Director
7. **Department Head** — Operational head of each department
8. **Engineering Manager** — Multi-squad delivery & people manager
9. **Project Manager** — Project scope, client delivery & resource manager
10. **Technical Lead** — Architecture & technical governance lead
11. **Team Lead** — Day-to-day squad lead & direct supervisor
12. **Senior Software Engineer** — Senior individual contributor
13. **Software Engineer** — Mid-level individual contributor
14. **Associate Software Engineer** — Entry-level engineer
15. **Intern** — Engineering / Corporate trainee

---

## 2. Department-Specific Reporting Structures

Not all departments follow the identical software-engineering ladder:

- **AI & ML / Software Development / Cloud Computing / Data Engineering**:
  `EVP/SVP -> VP -> Director -> Department Head -> Engineering Manager -> Project Manager -> Technical Lead -> Team Lead -> Senior Software Engineer -> Software Engineer -> Associate Software Engineer -> Intern`
- **Cybersecurity (Security)**:
  `EVP -> VP -> Director -> Department Head -> Security Engineering Manager -> Project Manager -> Security Architect -> Team Lead -> Senior Security Engineer -> Security Engineer -> Security Analyst -> Intern`
- **Quality Assurance & DevOps**:
  `EVP/SVP -> Director -> Department Head -> Engineering Manager -> Project Manager -> Technical Lead -> Team Lead -> Senior Software Engineer -> Software Engineer -> Associate Software Engineer -> Intern`
- **Human Resources**:
  `COO -> EVP -> VP -> Director -> Department Head -> HR Manager -> HR Business Partner -> Talent Acquisition Specialist / HR Operations Specialist -> Intern`
- **Finance and Administration**:
  `COO -> EVP -> VP -> Director -> Department Head -> Finance Manager -> Senior Financial Analyst -> Payroll Specialist / Accountant / Facilities & Admin Specialist -> Intern`

---

## 3. Dual Relationship Model (Reporting Manager vs Project Lead)

Every employee maintains:
- **Organizational Reporting Manager** (`manager_id` in `employees`): handles leave approvals, performance appraisals, and career progression.
- **Project Lead** (`project_lead_id` in `project_assignments`): handles sprint deliverables, technical reviews, and cross-functional project execution (e.g., QA, DevOps, Security, and Data engineers embedded in `VISTA-AI`, `CLOUDNEX`, `SECUREX`, `DATAPULSE`, `FINEDGE`, and `NEXUS-ERP`).

Machine-readable mapping: [`employee_role_mapping.json`](employee_role_mapping.json).
