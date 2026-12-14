"""Generate synthetic Indian HRMS data in SQLite (data/hrms.db).

Creates 5 departments (Engineering, Sales, Finance, HR, Operations) with 1 manager
per department and 200 total employees, plus payroll, leave balances, performance
reviews, and 3 fixed bcrypt-authenticated demo users.

The script is deterministic (seed=42 for Faker and random) and rerunnable.
"""

from __future__ import annotations

import random
import sqlite3
from pathlib import Path

import bcrypt
from faker import Faker

SEED = 42
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "hrms.db"

# Department configuration: name -> (manager_title, employee_count_excluding_manager, roles)
DEPARTMENTS: dict[str, tuple[str, int, list[str]]] = {
    "Engineering": (
        "Engineering Manager",
        59,
        [
            "Software Engineer",
            "Senior Software Engineer",
            "Staff Engineer",
            "QA Engineer",
            "DevOps Engineer",
            "Data Engineer",
        ],
    ),
    "Sales": (
        "Sales Manager",
        44,
        [
            "Sales Executive",
            "Account Executive",
            "Business Development Representative",
            "Key Account Manager",
            "Solutions Consultant",
        ],
    ),
    "Finance": (
        "Finance Manager",
        29,
        [
            "Financial Analyst",
            "Senior Accountant",
            "Payroll Specialist",
            "Tax Analyst",
            "FP&A Analyst",
        ],
    ),
    "HR": (
        "HR Manager",
        24,
        [
            "HR Generalist",
            "Talent Acquisition Specialist",
            "HR Operations Associate",
            "People Partner",
            "Learning & Development Specialist",
        ],
    ),
    "Operations": (
        "Operations Manager",
        39,
        [
            "Operations Associate",
            "Operations Analyst",
            "Supply Chain Coordinator",
            "Facilities Specialist",
            "Process Excellence Lead",
        ],
    ),
}

BANK_IFSC_PREFIXES = ["HDFC", "SBIN", "ICIC", "AXIS", "KKBK", "UTIB", "PUNB", "BARB"]

PERFORMANCE_YEARS = [2024, 2025]
RATING_NOTES: dict[int, list[str]] = {
    1: [
        "Did not meet core role expectations; performance improvement plan initiated.",
        "Missed key quarterly deliverables and requires closer supervision.",
    ],
    2: [
        "Partially met expectations; needs improvement in execution speed and ownership.",
        "Consistent effort, though delivery quality and timeliness fell short of targets.",
    ],
    3: [
        "Met all role expectations reliably and collaborated well across teams.",
        "Solid, steady performance with consistent completion of assigned objectives.",
    ],
    4: [
        "Exceeded expectations on key projects and mentored junior team members.",
        "Delivered high-impact outcomes ahead of schedule with minimal oversight.",
    ],
    5: [
        "Outstanding performance; drove critical initiatives and set a benchmark for peers.",
        "Exceptional leadership and execution resulting in measurable business impact.",
    ],
}


def init_schema(conn: sqlite3.Connection) -> None:
    """Drop existing tables and recreate the HRMS schema cleanly."""
    conn.executescript(
        """
        PRAGMA foreign_keys = OFF;

        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS performance;
        DROP TABLE IF EXISTS leave_balance;
        DROP TABLE IF EXISTS payroll;
        DROP TABLE IF EXISTS employees;

        PRAGMA foreign_keys = ON;

        CREATE TABLE employees (
            emp_id      TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            dept        TEXT NOT NULL,
            role        TEXT NOT NULL,
            manager_id  TEXT,
            email       TEXT NOT NULL UNIQUE,
            phone       TEXT NOT NULL,
            aadhaar     TEXT NOT NULL UNIQUE CHECK (length(aadhaar) = 12),
            pan         TEXT NOT NULL UNIQUE CHECK (length(pan) = 10),
            ifsc        TEXT NOT NULL CHECK (length(ifsc) = 11),
            FOREIGN KEY (manager_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE payroll (
            emp_id      TEXT PRIMARY KEY,
            ctc         INTEGER NOT NULL,
            basic       INTEGER NOT NULL,
            bank_acct   TEXT NOT NULL UNIQUE,
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE leave_balance (
            emp_id      TEXT PRIMARY KEY,
            casual      INTEGER NOT NULL,
            sick        INTEGER NOT NULL,
            earned      INTEGER NOT NULL,
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE performance (
            emp_id      TEXT NOT NULL,
            year        INTEGER NOT NULL,
            rating      INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
            notes       TEXT NOT NULL,
            PRIMARY KEY (emp_id, year),
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );

        CREATE TABLE users (
            username      TEXT PRIMARY KEY,
            emp_id        TEXT NOT NULL UNIQUE,
            role          TEXT NOT NULL CHECK (role IN ('employee', 'manager', 'hr')),
            password_hash TEXT NOT NULL,
            FOREIGN KEY (emp_id) REFERENCES employees (emp_id)
        );
        """
    )


def unique_aadhaar(rng: random.Random, seen: set[str]) -> str:
    """Generate a unique 12-digit Indian Aadhaar-style number."""
    while True:
        # Indian Aadhaar numbers do not start with 0 or 1.
        candidate = f"{rng.randint(2, 9)}{rng.randint(0, 10**11 - 1):011d}"
        if candidate not in seen:
            seen.add(candidate)
            return candidate


def unique_pan(rng: random.Random, seen: set[str]) -> str:
    """Generate a unique 10-character PAN (5 uppercase letters + 4 digits + 1 uppercase letter)."""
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
    """Generate an 11-character Indian IFSC code (4 letters + '0' + 6 digits)."""
    bank = rng.choice(BANK_IFSC_PREFIXES)
    branch = f"{rng.randint(1, 999999):06d}"
    return f"{bank}0{branch}"


def unique_bank_acct(rng: random.Random, seen: set[str]) -> str:
    """Generate a unique 12-digit bank account number."""
    while True:
        candidate = f"{rng.randint(10**11, 10**12 - 1)}"
        if candidate not in seen:
            seen.add(candidate)
            return candidate


def unique_email(name: str, emp_id: str, seen: set[str]) -> str:
    """Build a deterministic, unique corporate email address from employee name."""
    slug = ".".join(part.lower() for part in name.split() if part.isalpha())
    base = slug or emp_id.lower()
    candidate = f"{base}@acmecorp.in"
    if candidate not in seen:
        seen.add(candidate)
        return candidate
    suffix_candidate = f"{base}.{emp_id.lower()}@acmecorp.in"
    seen.add(suffix_candidate)
    return suffix_candidate


def generate_phone(rng: random.Random) -> str:
    """Generate a realistic 10-digit Indian mobile number with +91 prefix."""
    return f"+91-{rng.randint(6, 9)}{rng.randint(0, 10**9 - 1):09d}"


def hash_password(password: str) -> str:
    """Return a UTF-8 bcrypt password hash."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def generate_hrms_data(db_path: Path = DB_PATH) -> dict[str, object]:
    """Populate the HRMS SQLite database and return summary metadata."""
    db_path.parent.mkdir(parents=True, exist_ok=True)

    Faker.seed(SEED)
    fake = Faker("en_IN")
    fake.seed_instance(SEED)
    rng = random.Random(SEED)

    seen_aadhaar: set[str] = set()
    seen_pan: set[str] = set()
    seen_emails: set[str] = set()
    seen_accts: set[str] = set()

    employees_rows: list[tuple[object, ...]] = []
    payroll_rows: list[tuple[object, ...]] = []
    leave_rows: list[tuple[object, ...]] = []
    performance_rows: list[tuple[object, ...]] = []

    dept_managers: dict[str, str] = {}
    dept_counts: dict[str, int] = {dept: 0 for dept in DEPARTMENTS}
    demo_emp_id: str | None = None
    demo_hr_id: str | None = None

    emp_counter = 1

    def add_employee(dept: str, role: str, manager_id: str | None, is_manager: bool) -> str:
        nonlocal emp_counter
        emp_id = f"EMP{emp_counter:03d}"
        emp_counter += 1

        name = f"{fake.first_name()} {fake.last_name()}"
        email = unique_email(name, emp_id, seen_emails)
        phone = generate_phone(rng)
        aadhaar = unique_aadhaar(rng, seen_aadhaar)
        pan = unique_pan(rng, seen_pan)
        ifsc = generate_ifsc(rng)

        employees_rows.append(
            (emp_id, name, dept, role, manager_id, email, phone, aadhaar, pan, ifsc)
        )

        # Payroll in INR (annual CTC, basic ~45% of CTC rounded to nearest 1000)
        if is_manager:
            ctc = rng.randint(24, 45) * 100_000
        elif dept == "Engineering":
            ctc = rng.randint(8, 28) * 100_000
        else:
            ctc = rng.randint(5, 20) * 100_000
        basic = round(ctc * 0.45 / 1000) * 1000
        bank_acct = unique_bank_acct(rng, seen_accts)
        payroll_rows.append((emp_id, ctc, basic, bank_acct))

        # Leave balance
        casual = rng.randint(2, 12)
        sick = rng.randint(2, 12)
        earned = rng.randint(5, 30)
        leave_rows.append((emp_id, casual, sick, earned))

        # Performance records for 2024 and 2025
        for year in PERFORMANCE_YEARS:
            rating = rng.choices([1, 2, 3, 4, 5], weights=[5, 12, 38, 30, 15], k=1)[0]
            notes = rng.choice(RATING_NOTES[rating])
            performance_rows.append((emp_id, year, rating, notes))

        dept_counts[dept] += 1
        return emp_id

    # 1. Create 1 manager per department first so foreign keys to manager_id exist
    for dept, (manager_role, _, _) in DEPARTMENTS.items():
        mgr_id = add_employee(dept=dept, role=manager_role, manager_id=None, is_manager=True)
        dept_managers[dept] = mgr_id

    # 2. Create remaining employees under each department's manager
    for dept, (_, count, roles) in DEPARTMENTS.items():
        mgr_id = dept_managers[dept]
        for idx in range(count):
            # Designate one fixed HR employee as HR Admin for the HR demo user
            if dept == "HR" and idx == 0:
                role = "HR Admin"
            else:
                role = rng.choice(roles)
            emp_id = add_employee(dept=dept, role=role, manager_id=mgr_id, is_manager=False)

            if dept == "Engineering" and demo_emp_id is None:
                demo_emp_id = emp_id
            if dept == "HR" and idx == 0:
                demo_hr_id = emp_id

    assert demo_emp_id is not None and demo_hr_id is not None

    demo_users = [
        ("demo_employee", demo_emp_id, "employee", "Emp@1234"),
        ("demo_manager", dept_managers["Engineering"], "manager", "Mgr@1234"),
        ("demo_hr", demo_hr_id, "hr", "Hr@1234"),
    ]
    users_rows = [
        (username, emp_id, role, hash_password(password))
        for username, emp_id, role, password in demo_users
    ]

    with sqlite3.connect(db_path) as conn:
        init_schema(conn)
        conn.executemany(
            """
            INSERT INTO employees (emp_id, name, dept, role, manager_id, email, phone, aadhaar, pan, ifsc)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            employees_rows,
        )
        conn.executemany(
            "INSERT INTO payroll (emp_id, ctc, basic, bank_acct) VALUES (?, ?, ?, ?)",
            payroll_rows,
        )
        conn.executemany(
            "INSERT INTO leave_balance (emp_id, casual, sick, earned) VALUES (?, ?, ?, ?)",
            leave_rows,
        )
        conn.executemany(
            "INSERT INTO performance (emp_id, year, rating, notes) VALUES (?, ?, ?, ?)",
            performance_rows,
        )
        conn.executemany(
            "INSERT INTO users (username, emp_id, role, password_hash) VALUES (?, ?, ?, ?)",
            users_rows,
        )
        conn.commit()

    return {
        "db_path": db_path,
        "total_employees": len(employees_rows),
        "dept_counts": dept_counts,
        "dept_managers": dept_managers,
        "table_counts": {
            "employees": len(employees_rows),
            "payroll": len(payroll_rows),
            "leave_balance": len(leave_rows),
            "performance": len(performance_rows),
            "users": len(users_rows),
        },
        "demo_users": demo_users,
    }


def main() -> None:
    summary = generate_hrms_data()

    print(f"Database created at: {summary['db_path']}")
    print(f"Total employees: {summary['total_employees']}")
    print("\nDepartment breakdown:")
    for dept, count in summary["dept_counts"].items():
        mgr_id = summary["dept_managers"][dept]
        print(f"  - {dept:<12} {count:>3} employees (manager: {mgr_id})")

    print("\nTable row counts:")
    for table, count in summary["table_counts"].items():
        print(f"  - {table:<14} {count:>4} rows")

    print("\nFixed demo users:")
    for username, emp_id, role, password in summary["demo_users"]:
        print(f"  - {username:<14} emp_id={emp_id}  role={role:<8}  password={password}")


if __name__ == "__main__":
    main()
