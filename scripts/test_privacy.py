"""Test script for app/privacy.py: PII detection precision/recall, masking, and pseudonymization."""

from __future__ import annotations

import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.privacy import (
    DB_PATH,
    build_sanitized_prompt,
    depseudonymize,
    detect_pii,
    mask_text,
    pseudonymize,
    sanitize_text,
)

ENTITY_CANONICAL = {
    "AADHAAR": "AADHAAR",
    "PAN": "PAN",
    "IFSC": "IFSC",
    "IN_PHONE": "PHONE",
    "PHONE_NUMBER": "PHONE",
    "EMAIL_ADDRESS": "EMAIL",
    "PERSON": "PERSON",
}

# 18 sample sentences with ground-truth (canonical_entity, exact_text) annotations
TEST_CASES: list[tuple[str, list[tuple[str, str]]]] = [
    (
        "Isaac Bakshi submitted his Aadhaar 631116573584 for KYC verification.",
        [("PERSON", "Isaac Bakshi"), ("AADHAAR", "631116573584")],
    ),
    (
        "My spaced Aadhaar number is 6311 1657 3584 for tax filing.",
        [("AADHAAR", "6311 1657 3584")],
    ),
    (
        "Please update PAN DCTPR1424S in the payroll portal.",
        [("PAN", "DCTPR1424S")],
    ),
    (
        "Salary transfers use IFSC PUNB0033327 at the Delhi branch.",
        [("IFSC", "PUNB0033327")],
    ),
    (
        "You can reach Ayushman Chander on +91-9876543210 during work hours.",
        [("PERSON", "Ayushman Chander"), ("PHONE", "+91-9876543210")],
    ),
    (
        "For urgent HR support call +91 81234 56789 before 4 PM.",
        [("PHONE", "+91 81234 56789")],
    ),
    (
        "Her alternate mobile number is 9876501234 for OTP alerts.",
        [("PHONE", "9876501234")],
    ),
    (
        "Send the signed offer letter to isaac.bakshi@acmecorp.in today.",
        [("EMAIL", "isaac.bakshi@acmecorp.in")],
    ),
    (
        "Priya Nair has PAN ABCDE1234F and IFSC HDFC0001234 on file.",
        [("PERSON", "Priya Nair"), ("PAN", "ABCDE1234F"), ("IFSC", "HDFC0001234")],
    ),
    (
        "Rohan Mehta provided Aadhaar 4512 8890 3312 and mobile 7012345678.",
        [("PERSON", "Rohan Mehta"), ("AADHAAR", "4512 8890 3312"), ("PHONE", "7012345678")],
    ),
    (
        "Contact ananya.verma@acmecorp.in or 6987654321 for onboarding queries.",
        [("EMAIL", "ananya.verma@acmecorp.in"), ("PHONE", "6987654321")],
    ),
    (
        "Bank verification failed for IFSC SBIN0004521 and PAN QUKPC6304M.",
        [("IFSC", "SBIN0004521"), ("PAN", "QUKPC6304M")],
    ),
    (
        "Verify Aadhaar 917650808629 and email ayushman.chander@acmecorp.in before payout.",
        [("AADHAAR", "917650808629"), ("EMAIL", "ayushman.chander@acmecorp.in")],
    ),
    (
        "Vikram Kulkarni registered IFSC ICIC0000892 with phone +91-7890123456.",
        [("PERSON", "Vikram Kulkarni"), ("IFSC", "ICIC0000892"), ("PHONE", "+91-7890123456")],
    ),
    (
        "Neha Deshmukh updated her PAN ZXYWV9876K and Aadhaar 7788 9900 1122.",
        [("PERSON", "Neha Deshmukh"), ("PAN", "ZXYWV9876K"), ("AADHAAR", "7788 9900 1122")],
    ),
    # Clean negative examples (no PII)
    (
        "Full-time employees receive 12 casual leaves and 12 sick leaves per year.",
        [],
    ),
    (
        "Salary revisions take effect on April 1 after February 28 calibration.",
        [],
    ),
    (
        "Gifts valued above INR 2,500 from vendors must be declined immediately.",
        [],
    ),
]


def evaluate_pii_detection() -> tuple[float, float]:
    """Run PII detection across sample sentences and print precision and recall."""
    tp = 0
    fp = 0
    fn = 0
    per_entity = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})

    print(f"Running PII detection evaluation on {len(TEST_CASES)} sample sentences...\n")

    for idx, (sentence, expected_list) in enumerate(TEST_CASES, start=1):
        detected = detect_pii(sentence)
        pred_set = {
            (ENTITY_CANONICAL.get(r.entity_type, r.entity_type), sentence[r.start : r.end].strip())
            for r in detected
        }
        gold_set = set(expected_list)

        matched = pred_set & gold_set
        false_pos = pred_set - gold_set
        false_neg = gold_set - pred_set

        tp += len(matched)
        fp += len(false_pos)
        fn += len(false_neg)

        for ent, _ in matched:
            per_entity[ent]["tp"] += 1
        for ent, _ in false_pos:
            per_entity[ent]["fp"] += 1
        for ent, _ in false_neg:
            per_entity[ent]["fn"] += 1

        if false_pos or false_neg:
            print(f"  [Mismatch #{idx}] {sentence}")
            if false_pos:
                print(f"    FP: {sorted(false_pos)}")
            if false_neg:
                print(f"    FN: {sorted(false_neg)}")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    print("Per-entity metrics:")
    for ent in sorted(per_entity):
        s = per_entity[ent]
        p = s["tp"] / (s["tp"] + s["fp"]) if (s["tp"] + s["fp"]) else 0.0
        r = s["tp"] / (s["tp"] + s["fn"]) if (s["tp"] + s["fn"]) else 0.0
        print(f"  {ent:<8} TP={s['tp']:<2} FP={s['fp']:<2} FN={s['fn']:<2} Precision={p:.3f} Recall={r:.3f}")

    print(
        f"\nOverall PII Detection (n={len(TEST_CASES)} sentences): "
        f"TP={tp}, FP={fp}, FN={fn} | Precision={precision:.4f} ({precision*100:.1f}%), "
        f"Recall={recall:.4f} ({recall*100:.1f}%), F1={f1:.4f}"
    )
    return precision, recall


def test_masking_and_pseudonymization() -> None:
    """Verify mask_text, deterministic SQLite pseudonymize, role-gated depseudonymize, and prompt sanitization."""
    sample = (
        "Isaac Bakshi (email: isaac.bakshi@acmecorp.in, phone: +91-9876543210) "
        "has Aadhaar 6311 1657 3584, PAN DCTPR1424S, and IFSC PUNB0033327."
    )

    masked = mask_text(sample)
    assert "<EMAIL>" in masked, f"Expected <EMAIL> in {masked}"
    assert "<PHONE>" in masked, f"Expected <PHONE> in {masked}"
    assert "<AADHAAR>" in masked, f"Expected <AADHAAR> in {masked}"
    assert "<PAN>" in masked, f"Expected <PAN> in {masked}"
    assert "<IFSC>" in masked, f"Expected <IFSC> in {masked}"
    assert "6311 1657 3584" not in masked
    assert "DCTPR1424S" not in masked
    assert "PUNB0033327" not in masked

    # Deterministic pseudonymization across multiple calls
    p1 = pseudonymize("Isaac Bakshi reports within Engineering.")
    p2 = pseudonymize("Approve leave for Isaac Bakshi and Ayushman Chander.")
    token_isaac_1 = p1.split()[0]
    assert token_isaac_1.startswith("EMP_"), f"Expected EMP_XXXX token, got: {p1}"
    assert token_isaac_1 in p2, f"Expected stable token {token_isaac_1} in: {p2}"
    assert "Isaac Bakshi" not in p1 and "Isaac Bakshi" not in p2
    assert "Ayushman Chander" not in p2

    # Role-gated depseudonymize
    denied = depseudonymize(p2, user_role="employee")
    assert "Isaac Bakshi" not in denied and token_isaac_1 in denied

    allowed = depseudonymize(p2, user_role="hr")
    assert "Isaac Bakshi" in allowed and "Ayushman Chander" in allowed

    # Sanitization before embedding & LLM prompt
    sanitized = sanitize_text(sample)
    _, prompt = build_sanitized_prompt(
        question="What is Isaac Bakshi's PAN DCTPR1424S?",
        context_chunks=[sample],
    )
    assert "Isaac Bakshi" not in sanitized and "Isaac Bakshi" not in prompt
    assert "DCTPR1424S" not in prompt
    assert "6311 1657 3584" not in prompt
    assert "<PAN>" in prompt and "<AADHAAR>" in prompt and token_isaac_1 in prompt

    with sqlite3.connect(DB_PATH) as conn:
        count = conn.execute("SELECT COUNT(*) FROM pseudonyms").fetchone()[0]

    print("\nMasking & Pseudonymization checks passed!")
    print(f"  Masked only      : {masked}")
    print(f"  Sanitized full   : {sanitized}")
    print(f"  Depseudonymize(emp): {denied}")
    print(f"  Depseudonymize(hr) : {allowed}")
    print(f"  SQLite pseudonyms: {count} rows stored in data/hrms.db")


if __name__ == "__main__":
    evaluate_pii_detection()
    test_masking_and_pseudonymization()
