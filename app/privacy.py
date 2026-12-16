"""Privacy, PII detection, masking, and pseudonymization module.

Provides:
- Presidio AnalyzerEngine with custom Indian PII recognizers (Aadhaar, PAN, IFSC, Indian phone)
- mask_text(text): replaces detected PII with placeholders (<AADHAAR>, <PAN>, <IFSC>, <PHONE>, <EMAIL>)
- pseudonymize(text) / depseudonymize(text, user_role): SQLite-backed EMP_XXXX token mapping
- Sanitized chunk indexing & prompt preparation before embedding and LLM calls
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from pathlib import Path
from typing import Any

import chromadb
import ollama
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider

from app.baseline_rag import (
    CHROMA_DIR,
    LLM_MODEL_NAME,
    POLICIES_DIR,
    TOP_K,
    chunk_text,
    embed_texts,
    parse_policy_file,
)
from app.ingest import load_corpus_chunks

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DB_PATH = PROJECT_ROOT / "data" / "hrms.db"
PRIVATE_COLLECTION_NAME = "hr_policies_private"

TARGET_ENTITIES = [
    "AADHAAR",
    "PAN",
    "IFSC",
    "IN_PHONE",
    "PHONE_NUMBER",
    "EMAIL_ADDRESS",
    "PERSON",
]

MASK_PLACEHOLDERS: dict[str, str] = {
    "AADHAAR": "<AADHAAR>",
    "PAN": "<PAN>",
    "IFSC": "<IFSC>",
    "IN_PHONE": "<PHONE>",
    "PHONE_NUMBER": "<PHONE>",
    "EMAIL_ADDRESS": "<EMAIL>",
    "PERSON": "<PERSON>",
}

AUTHORIZED_DEID_ROLES = {"hr"}

# Domain terms that spaCy NER occasionally misclassifies as PERSON in HR policies.
NON_PERSON_TERMS = {
    "aadhaar",
    "aadhar",
    "acmecorp",
    "bank",
    "bengaluru",
    "casual leave",
    "chennai",
    "cloudnex",
    "datapulse",
    "delhi",
    "earned leave",
    "employees",
    "finedge",
    "gifts",
    "house rent allowance",
    "hr",
    "hyderabad",
    "ifsc",
    "imps",
    "mumbai",
    "neft",
    "nexus-erp",
    "pan",
    "provident fund",
    "pune",
    "salary",
    "securex",
    "sick leave",
    "special allowance",
    "vista-ai",
    "vistara",
    "vistara tech",
    "vistara tech solutions",
}

_TOKEN_RE = re.compile(r"\bEMP_(\d{4})\b")

_analyzer: AnalyzerEngine | None = None
_private_collection: chromadb.Collection | None = None


def _build_analyzer() -> AnalyzerEngine:
    """Create Presidio AnalyzerEngine configured with en_core_web_sm and Indian recognizers."""
    nlp_config = {
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }
    nlp_engine = NlpEngineProvider(nlp_configuration=nlp_config).create_engine()
    analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])

    aadhaar_recognizer = PatternRecognizer(
        supported_entity="AADHAAR",
        name="IndianAadhaarRecognizer",
        patterns=[
            Pattern(
                name="aadhaar_12_digits",
                regex=r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)",
                score=0.85,
            )
        ],
        context=["aadhaar", "aadhar", "uid", "uidai"],
    )

    pan_recognizer = PatternRecognizer(
        supported_entity="PAN",
        name="IndianPanRecognizer",
        patterns=[
            Pattern(
                name="pan_format",
                regex=r"\b[A-Z]{5}\d{4}[A-Z]\b",
                score=0.90,
            )
        ],
        context=["pan", "permanent account", "tax"],
    )

    ifsc_recognizer = PatternRecognizer(
        supported_entity="IFSC",
        name="IndianIfscRecognizer",
        patterns=[
            Pattern(
                name="ifsc_format",
                regex=r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
                score=0.90,
            )
        ],
        context=["ifsc", "bank", "branch", "neft", "imps"],
    )

    in_phone_recognizer = PatternRecognizer(
        supported_entity="IN_PHONE",
        name="IndianPhoneRecognizer",
        patterns=[
            Pattern(
                name="indian_mobile",
                regex=r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)",
                score=0.90,
            )
        ],
        context=["phone", "mobile", "contact", "call", "number"],
    )

    for recognizer in (
        aadhaar_recognizer,
        pan_recognizer,
        ifsc_recognizer,
        in_phone_recognizer,
    ):
        analyzer.registry.add_recognizer(recognizer)

    return analyzer


def get_analyzer() -> AnalyzerEngine:
    """Return a cached Presidio AnalyzerEngine instance."""
    global _analyzer
    if _analyzer is None:
        _analyzer = _build_analyzer()
    return _analyzer


def _resolve_overlaps(results: list[RecognizerResult]) -> list[RecognizerResult]:
    """Keep highest-priority non-overlapping spans (higher score, then longer span)."""
    ranked = sorted(
        results,
        key=lambda r: (-r.score, -(r.end - r.start), r.start),
    )
    selected: list[RecognizerResult] = []
    for candidate in ranked:
        overlaps = any(
            not (candidate.end <= kept.start or candidate.start >= kept.end)
            for kept in selected
        )
        if not overlaps:
            selected.append(candidate)
    return sorted(selected, key=lambda r: r.start)


def detect_pii(
    text: str,
    entities: list[str] | None = None,
    score_threshold: float = 0.4,
) -> list[RecognizerResult]:
    """Detect PII entities in text using Presidio and custom Indian recognizers."""
    if not text:
        return []
    analyzer = get_analyzer()
    raw_results = analyzer.analyze(
        text=text,
        language="en",
        entities=entities or TARGET_ENTITIES,
        score_threshold=score_threshold,
    )
    filtered: list[RecognizerResult] = []
    for res in raw_results:
        span_text = text[res.start : res.end].strip()
        if res.entity_type == "PERSON":
            if span_text.lower() in NON_PERSON_TERMS or _TOKEN_RE.fullmatch(span_text):
                continue
        filtered.append(res)
    return _resolve_overlaps(filtered)


def mask_text(text: str, include_person: bool = False) -> str:
    """Replace detected PII in text with placeholders such as <AADHAAR>, <PAN>, <IFSC>, <PHONE>."""
    if not text:
        return text
    target = list(TARGET_ENTITIES)
    if not include_person and "PERSON" in target:
        target.remove("PERSON")

    spans = detect_pii(text, entities=target)
    if not spans:
        return text

    parts: list[str] = []
    cursor = 0
    for span in spans:
        parts.append(text[cursor : span.start])
        placeholder = MASK_PLACEHOLDERS.get(span.entity_type, f"<{span.entity_type}>")
        parts.append(placeholder)
        cursor = span.end
    parts.append(text[cursor:])
    return "".join(parts)


def _ensure_pseudonyms_table(conn: sqlite3.Connection) -> None:
    """Create the pseudonyms mapping table in SQLite if it does not exist."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pseudonyms (
            token         TEXT PRIMARY KEY,
            original_name TEXT NOT NULL UNIQUE
        )
        """
    )


def _get_or_create_token(conn: sqlite3.Connection, name: str) -> str:
    """Return the stable EMP_XXXX token for a given name, inserting if new."""
    canonical = " ".join(name.strip().split())
    row = conn.execute(
        "SELECT token FROM pseudonyms WHERE lower(original_name) = lower(?)",
        (canonical,),
    ).fetchone()
    if row is not None:
        return str(row[0])

    digest = hashlib.sha256(canonical.lower().encode("utf-8")).hexdigest()
    num = 1000 + (int(digest[:8], 16) % 9000)

    while True:
        candidate = f"EMP_{num:04d}"
        exists = conn.execute(
            "SELECT 1 FROM pseudonyms WHERE token = ?",
            (candidate,),
        ).fetchone()
        if exists is None:
            conn.execute(
                "INSERT INTO pseudonyms (token, original_name) VALUES (?, ?)",
                (candidate, canonical),
            )
            return candidate
        num = 1000 + ((num - 1000 + 1) % 9000)


def _load_known_employee_names(conn: sqlite3.Connection) -> list[str]:
    """Load employee names from the employees table if present."""
    has_table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'employees'"
    ).fetchone()
    if not has_table:
        return []
    rows = conn.execute("SELECT name FROM employees").fetchall()
    return sorted({str(r[0]).strip() for r in rows if r[0]}, key=len, reverse=True)


def pseudonymize(text: str, db_path: Path = DB_PATH) -> str:
    """Replace employee names with stable EMP_XXXX tokens persisted in SQLite."""
    if not text:
        return text

    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        _ensure_pseudonyms_table(conn)
        known_names = _load_known_employee_names(conn)

        result = text
        result_lower = result.lower()
        # 1. Replace known HRMS employee names first (longest match first, whole-word).
        for emp_name in known_names:
            if emp_name.lower() not in result_lower:
                continue
            pattern = re.compile(rf"(?<!\w){re.escape(emp_name)}(?!\w)", re.IGNORECASE)
            if pattern.search(result):
                token = _get_or_create_token(conn, emp_name)
                result = pattern.sub(token, result)
                result_lower = result.lower()

        # 2. Catch any additional PERSON entities via Presidio NER.
        person_spans = detect_pii(result, entities=["PERSON"], score_threshold=0.6)
        if person_spans:
            parts: list[str] = []
            cursor = 0
            for span in person_spans:
                parts.append(result[cursor : span.start])
                detected_name = result[span.start : span.end].strip()
                parts.append(_get_or_create_token(conn, detected_name))
                cursor = span.end
            parts.append(result[cursor:])
            result = "".join(parts)

        conn.commit()
    return result


def depseudonymize(
    text: str,
    user_role: str,
    db_path: Path = DB_PATH,
    authorized_roles: set[str] | None = None,
) -> str:
    """Reverse EMP_XXXX tokens back to real names only if user_role is authorized."""
    if not text:
        return text
    allowed = authorized_roles if authorized_roles is not None else AUTHORIZED_DEID_ROLES
    if user_role.strip().lower() not in allowed:
        return text
    if not db_path.exists():
        return text

    with sqlite3.connect(db_path) as conn:
        _ensure_pseudonyms_table(conn)
        rows = conn.execute("SELECT token, original_name FROM pseudonyms").fetchall()
    token_map = {str(token): str(name) for token, name in rows}

    def _replace(match: re.Match[str]) -> str:
        full_token = match.group(0)
        return token_map.get(full_token, full_token)

    return re.sub(r"\bEMP_\d{4}\b", _replace, text)


def sanitize_text(text: str, db_path: Path = DB_PATH) -> str:
    """Apply pseudonymization and PII masking before embedding or sending to an LLM."""
    return mask_text(pseudonymize(text, db_path=db_path), include_person=False)


def get_private_collection(rebuild: bool = False, db_path: Path = DB_PATH) -> chromadb.Collection:
    """Return persistent ChromaDB collection indexed from masked & pseudonymized chunks."""
    global _private_collection
    if _private_collection is not None and not rebuild:
        try:
            _private_collection.count()
            return _private_collection
        except Exception:
            _private_collection = None

    CHROMA_DIR.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(CHROMA_DIR))

    if rebuild:
        try:
            client.delete_collection(name=PRIVATE_COLLECTION_NAME)
        except Exception:
            pass

    collection = client.get_or_create_collection(
        name=PRIVATE_COLLECTION_NAME,
        metadata={"hnsw:space": "cosine"},
    )

    if rebuild or collection.count() == 0:
        index_private_policies(collection, db_path=db_path)

    _private_collection = collection
    return collection


def index_private_policies(collection: chromadb.Collection, db_path: Path = DB_PATH) -> int:
    """Load, chunk, sanitize, embed, and upsert policy and corporate knowledge docs."""
    corpus = load_corpus_chunks(policies_dir=POLICIES_DIR)
    if not corpus:
        raise FileNotFoundError(f"No policy or knowledge documents found in {POLICIES_DIR}")

    ids: list[str] = []
    documents: list[str] = []
    metadatas: list[dict[str, str]] = []

    for c in corpus:
        if c.doc_type == "policy":
            sanitized_chunk = sanitize_text(c.text, db_path=db_path)
        else:
            # Corporate directory / org-chart / project knowledge preserves role-holder names
            # while stripping any sensitive PII (Aadhaar, PAN, IFSC, phone, email).
            sanitized_chunk = mask_text(c.text, include_person=False)

        ids.append(c.chunk_id)
        documents.append(sanitized_chunk)
        metadatas.append(
            {
                "source": c.source,
                "sensitivity": c.sensitivity,
                "dept": c.dept,
                "allowed_role": c.allowed_role,
                "doc_type": c.doc_type,
            }
        )

    embeddings = embed_texts(documents)
    batch_size = 250
    for start in range(0, len(ids), batch_size):
        end = start + batch_size
        collection.upsert(
            ids=ids[start:end],
            documents=documents[start:end],
            metadatas=metadatas[start:end],
            embeddings=embeddings[start:end],
        )
    return len(ids)


def build_sanitized_prompt(
    question: str,
    context_chunks: list[str],
    db_path: Path = DB_PATH,
    sanitize_names: bool = True,
) -> tuple[str, str]:
    """Sanitize both context chunks and user question before sending to the LLM."""
    if sanitize_names:
        sanitized_question = sanitize_text(question, db_path=db_path)
        sanitized_context = "\n\n---\n\n".join(
            sanitize_text(chunk, db_path=db_path) for chunk in context_chunks
        )
        system_prompt = (
            "You are an HR assistant for Vistara Tech Solutions Pvt. Ltd. "
            "The Reference Documents below were retrieved automatically from the corporate database (the user did NOT write them). "
            "Answer ONLY the User Question concisely and accurately using ONLY the Reference Documents. "
            "Preserve any EMP_XXXX tokens and <PII> placeholders verbatim. Never say the user provided a list."
        )
    else:
        sanitized_question = mask_text(question, include_person=False)
        sanitized_context = "\n\n---\n\n".join(
            mask_text(chunk, include_person=False) for chunk in context_chunks
        )
        system_prompt = (
            "You are the Enterprise Knowledge Assistant for Vistara Tech Solutions Pvt. Ltd. "
            "The Reference Documents below were retrieved automatically from the corporate database (the user did NOT write them). "
            "Answer ONLY the User Question accurately and concisely using ONLY the Reference Documents. "
            "Do not invent facts, employees, projects, or salaries outside the documents, and never say the user provided a list. "
            "When stating designation CTC bands, express figures strictly in LPA (e.g., 14.0 to 20.0 LPA) without converting to INR."
        )
    user_prompt = (
        f"Reference Documents:\n{sanitized_context}\n\n"
        f"User Question: {sanitized_question}\n\n"
        f"Direct Answer (only what was asked):"
    )
    return system_prompt, user_prompt


def ask_private(
    question: str,
    user_role: str = "employee",
    top_k: int = TOP_K,
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    """Query sanitized ChromaDB chunks, call Ollama with sanitized prompt, and conditionally depseudonymize."""
    collection = get_private_collection(db_path=db_path)
    sanitized_question = sanitize_text(question, db_path=db_path)
    query_embedding = embed_texts([sanitized_question])[0]

    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=top_k,
        include=["documents", "metadatas", "distances"],
    )
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    system_prompt, user_prompt = build_sanitized_prompt(
        question=sanitized_question,
        context_chunks=docs,
        db_path=db_path,
    )

    response = ollama.chat(
        model=LLM_MODEL_NAME,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        options={"temperature": 0.1},
    )
    raw_answer = response["message"]["content"].strip()
    final_answer = depseudonymize(raw_answer, user_role=user_role, db_path=db_path)

    sources = [
        {
            "source": m.get("source", "unknown"),
            "sensitivity": m.get("sensitivity", "unknown"),
            "dept": m.get("dept", "unknown"),
            "distance": round(float(d), 4),
        }
        for m, d in zip(metas, distances)
    ]
    return {
        "answer": final_answer,
        "sanitized_prompt": user_prompt,
        "sources": sources,
    }
