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
from app.ingest import (
    CHUNK_OVERLAP,
    CHUNK_WORDS,
    POLICIES_DIR,
    chunk_text,
    load_corpus_chunks,
    parse_policy_file,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CHROMA_DIR = PROJECT_ROOT / "data" / "chroma"
COLLECTION_NAME = "hr_policies_baseline"
EMBED_MODEL_NAME = "BAAI/bge-small-en-v1.5"
LLM_MODEL_NAME = "llama3.2:3b"

TOP_K = 3

_embedder: SentenceTransformer | None = None
_collection: chromadb.Collection | None = None


from sentence_transformers import SentenceTransformer


def get_embedder() -> SentenceTransformer:
    """Lazily load and cache the bge-small sentence-transformer model (offline-first)."""
    global _embedder
    if _embedder is None:
        try:
            _embedder = SentenceTransformer(EMBED_MODEL_NAME, local_files_only=True)
        except Exception:
            _embedder = SentenceTransformer(EMBED_MODEL_NAME)
    return _embedder


def embed_texts(texts: list[str]) -> list[list[float]]:
    """Generate L2-normalized embeddings for a list of strings."""
    model = get_embedder()
    vectors = model.encode(texts, batch_size=128, normalize_embeddings=True, show_progress_bar=False)
    return vectors.tolist()


def get_collection(rebuild: bool = False) -> chromadb.Collection:
    """Return the persistent ChromaDB collection, indexing policies if needed."""
    global _collection
    if _collection is not None and not rebuild:
        try:
            _collection.count()
            return _collection
        except Exception:
            _collection = None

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
    """Load, chunk, embed, and upsert all policy and corporate knowledge docs into ChromaDB."""
    corpus = load_corpus_chunks(policies_dir=POLICIES_DIR)
    if not corpus:
        raise FileNotFoundError(f"No policy or knowledge documents found in {POLICIES_DIR}")

    ids = [c.chunk_id for c in corpus]
    documents = [c.baseline_text for c in corpus]
    metadatas = [
        {
            "source": c.source,
            "sensitivity": c.sensitivity,
            "dept": c.dept,
            "allowed_role": c.allowed_role,
            "doc_type": c.doc_type,
        }
        for c in corpus
    ]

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
