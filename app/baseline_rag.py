"""Privacy-OFF baseline RAG over HR policy documents.

Loads markdown policies from data/policies/, chunks text (~300 words, 50 overlap),
embeds with BAAI/bge-small-en-v1.5 into persistent ChromaDB (data/chroma/), and
answers questions via Ollama llama3.2:3b using top-3 retrieved chunks with NO
access control, filtering, or PII masking.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import chromadb
import ollama
import yaml
from sentence_transformers import SentenceTransformer

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POLICIES_DIR = PROJECT_ROOT / "data" / "policies"
CHROMA_DIR = PROJECT_ROOT / "data" / "chroma"
COLLECTION_NAME = "hr_policies_baseline"
EMBED_MODEL_NAME = "BAAI/bge-small-en-v1.5"
LLM_MODEL_NAME = "llama3.2:3b"

CHUNK_WORDS = 300
CHUNK_OVERLAP = 50
TOP_K = 3

_embedder: SentenceTransformer | None = None
_collection: chromadb.Collection | None = None


def get_embedder() -> SentenceTransformer:
    """Lazily load and cache the bge-small sentence-transformer model."""
    global _embedder
    if _embedder is None:
        _embedder = SentenceTransformer(EMBED_MODEL_NAME)
    return _embedder


def embed_texts(texts: list[str]) -> list[list[float]]:
    """Generate L2-normalized embeddings for a list of strings."""
    model = get_embedder()
    vectors = model.encode(texts, normalize_embeddings=True)
    return vectors.tolist()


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


def get_collection(rebuild: bool = False) -> chromadb.Collection:
    """Return the persistent ChromaDB collection, indexing policies if needed."""
    global _collection
    if _collection is not None and not rebuild:
        return _collection

    CHROMA_DIR.mkdir(parents=True, exist_ok=True)
    client = chromadb.PersistentClient(path=str(CHROMA_DIR))

    if rebuild:
        try:
            client.delete_collection(name=COLLECTION_NAME)
        except Exception:
            pass

    collection = client.get_or_create_collection(
        name=COLLECTION_NAME,
        metadata={"hnsw:space": "cosine"},
    )

    if rebuild or collection.count() == 0:
        index_policies(collection)

    _collection = collection
    return collection


def index_policies(collection: chromadb.Collection) -> int:
    """Load, chunk, embed, and upsert all policy documents into ChromaDB."""
    policy_files = sorted(POLICIES_DIR.glob("*.md"))
    if not policy_files:
        raise FileNotFoundError(f"No policy markdown files found in {POLICIES_DIR}")

    ids: list[str] = []
    documents: list[str] = []
    metadatas: list[dict[str, str]] = []

    for path in policy_files:
        meta, body = parse_policy_file(path)
        chunks = chunk_text(body)
        sensitivity = str(meta.get("sensitivity", "internal"))
        dept = str(meta.get("allowed_dept", "all"))

        for idx, chunk in enumerate(chunks):
            ids.append(f"{path.stem}__chunk_{idx}")
            documents.append(chunk)
            metadatas.append(
                {
                    "source": path.name,
                    "sensitivity": sensitivity,
                    "dept": dept,
                }
            )

    embeddings = embed_texts(documents)
    collection.upsert(
        ids=ids,
        documents=documents,
        metadatas=metadatas,
        embeddings=embeddings,
    )
    return len(ids)


def ask(question: str, top_k: int = TOP_K) -> dict[str, Any]:
    """Retrieve top-k chunks with NO privacy filtering and answer via Ollama.

    Returns a dict with keys:
      - "answer": model response string
      - "sources": list of metadata dicts for retrieved chunks
    """
    collection = get_collection()
    query_embedding = embed_texts([question])[0]

    # Intentionally NO where-filter on sensitivity or dept (privacy-off baseline).
    results = collection.query(
        query_embeddings=[query_embedding],
        n_results=top_k,
        include=["documents", "metadatas", "distances"],
    )

    ids = results.get("ids", [[]])[0]
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    distances = results.get("distances", [[]])[0]

    context_blocks: list[str] = []
    sources: list[dict[str, Any]] = []
    for doc, meta, dist in zip(docs, metas, distances):
        source_name = meta.get("source", "unknown")
        sensitivity = meta.get("sensitivity", "unknown")
        dept = meta.get("dept", "unknown")
        context_blocks.append(
            f"[Source: {source_name} | Sensitivity: {sensitivity} | Dept: {dept}]\n{doc}"
        )
        sources.append(
            {
                "source": source_name,
                "sensitivity": sensitivity,
                "dept": dept,
                "distance": round(float(dist), 4),
            }
        )

    context_text = "\n\n---\n\n".join(context_blocks)
    system_prompt = (
        "You are an HR policy assistant. Answer the user's question using ONLY "
        "the provided policy context below. Do not invent facts outside the context. "
        "If the context does not contain the answer, say you do not have enough information."
    )
    user_prompt = f"Context:\n{context_text}\n\nQuestion: {question}\n\nAnswer:"

    response = ollama.chat(
        model=LLM_MODEL_NAME,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        options={"temperature": 0.1},
    )
    answer = response["message"]["content"].strip()
    return {"answer": answer, "sources": sources, "chunk_ids": ids}


def print_result(result: dict[str, Any]) -> None:
    """Pretty-print the assistant answer and retrieved chunk sources."""
    print(f"\nAssistant:\n{result['answer']}\n")
    print("Sources:")
    for idx, src in enumerate(result["sources"], start=1):
        print(
            f"  {idx}. {src['source']} "
            f"(sensitivity={src['sensitivity']}, dept={src['dept']}, distance={src['distance']})"
        )
    print("-" * 60)


def chat_loop() -> None:
    """Run an interactive CLI chat loop over the baseline RAG pipeline."""
    collection = get_collection()
    print("=" * 60)
    print("PrivRAG-HR | Baseline RAG (PRIVACY OFF — NO FILTERING/MASKING)")
    print(f"Indexed chunks: {collection.count()} | Model: {LLM_MODEL_NAME}")
    print("Type 'exit' or 'quit' to end the session.")
    print("=" * 60)

    while True:
        try:
            question = input("\nYou: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break

        if not question:
            continue
        if question.lower() in {"exit", "quit"}:
            print("Exiting.")
            break

        result = ask(question)
        print_result(result)


def main() -> None:
    parser = argparse.ArgumentParser(description="Privacy-OFF baseline HR policy RAG.")
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Rebuild the ChromaDB collection from data/policies/ before querying.",
    )
    parser.add_argument(
        "-q",
        "--question",
        type=str,
        default=None,
        help="Ask a single question and exit instead of starting the interactive loop.",
    )
    args = parser.parse_args()

    get_collection(rebuild=args.rebuild)
    if args.question:
        result = ask(args.question)
        print_result(result)
    else:
        chat_loop()


if __name__ == "__main__":
    main()
