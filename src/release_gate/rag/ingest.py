"""Ingestion pipeline for the waiver-precedent / security-policy RAG
corpus: chunk each source doc, embed, and upsert into the RAG store. Run
at API startup (see api/app.py) against the bundled sample corpus under
`rag/corpus/`, and callable standalone to re-ingest after a new waiver
closes or a policy doc changes.
"""

from __future__ import annotations

import re
from pathlib import Path

from release_gate.rag.vector_store import RAGDocument, RAGStore

CORPUS_DIR = Path(__file__).parent / "corpus"
_CHUNK_MAX_CHARS = 800


def _chunk(text: str, max_chars: int = _CHUNK_MAX_CHARS) -> list[str]:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    buffer = ""
    for para in paragraphs:
        if len(buffer) + len(para) + 2 <= max_chars:
            buffer = f"{buffer}\n\n{para}" if buffer else para
        else:
            if buffer:
                chunks.append(buffer)
            buffer = para
    if buffer:
        chunks.append(buffer)
    return chunks or [text]


def _doc_type_for(path: Path) -> str:
    return "waiver_precedent" if "waiver" in path.stem else "policy_doc"


def ingest_directory(store: RAGStore, directory: Path = CORPUS_DIR) -> int:
    total = 0
    for path in sorted(directory.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        doc_type = _doc_type_for(path)
        chunks = _chunk(text)
        documents = [
            RAGDocument(
                doc_id=f"{path.stem}#{i}",
                doc_type=doc_type,
                text=chunk,
                metadata={"source": path.name},
            )
            for i, chunk in enumerate(chunks)
        ]
        total += store.upsert(documents)
    return total


def ingest_default_corpus(store: RAGStore) -> int:
    return ingest_directory(store, CORPUS_DIR)
