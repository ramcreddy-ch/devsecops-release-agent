"""Long-term memory: pgvector-backed RAG store for the waiver-precedent
library and org security policy documents.

The Risk Scoring Agent retrieves relevant precedent for a finding's
CVE/rule ("have we waived this exact CVE before, and why") to inform the
narrative it attaches to a risk-score breakdown -- retrieval NEVER changes
the deterministic decision boundary, only the human-facing explanation
(see agents/risk_scoring_agent.py and docs/adr/0001).

`embed_text` is a tiny deterministic bag-of-hashes embedding, not a real
model call -- good enough to make cosine similarity meaningfully rank
"similar wording" in tests/CI without a network dependency. Swap for a
real embedding client in production by replacing this one function.
"""

from __future__ import annotations

import hashlib
import math
from typing import Protocol

EMBEDDING_DIM = 384


def embed_text(text: str, dim: int = EMBEDDING_DIM) -> list[float]:
    vector = [0.0] * dim
    for token in text.lower().split():
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        vector[idx] += sign
    norm = math.sqrt(sum(v * v for v in vector)) or 1.0
    return [v / norm for v in vector]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b, strict=True))


class RAGDocument:
    __slots__ = ("doc_id", "doc_type", "text", "metadata", "embedding")

    def __init__(
        self,
        doc_id: str,
        doc_type: str,
        text: str,
        metadata: dict[str, str],
        embedding: list[float] | None = None,
    ) -> None:
        self.doc_id = doc_id
        self.doc_type = doc_type  # "waiver_precedent" | "policy_doc"
        self.text = text
        self.metadata = metadata
        self.embedding = embedding or embed_text(text)


class RAGStore(Protocol):
    def upsert(self, documents: list[RAGDocument]) -> int: ...

    def search(self, query: str, k: int = 5, doc_type: str | None = None) -> list[RAGDocument]: ...

    def all_documents(self) -> list[RAGDocument]: ...


class InMemoryRAGStore:
    """Default backend for tests, CI, and local dev. Production swaps this
    for a pgvector-backed implementation behind the same Protocol; nothing
    upstream depends on the storage engine."""

    def __init__(self) -> None:
        self._documents: dict[str, RAGDocument] = {}

    def upsert(self, documents: list[RAGDocument]) -> int:
        for doc in documents:
            self._documents[doc.doc_id] = doc
        return len(documents)

    def search(self, query: str, k: int = 5, doc_type: str | None = None) -> list[RAGDocument]:
        query_vec = embed_text(query)
        candidates = [
            d for d in self._documents.values() if doc_type is None or d.doc_type == doc_type
        ]
        scored = sorted(
            candidates, key=lambda d: cosine_similarity(query_vec, d.embedding), reverse=True
        )
        return scored[:k]

    def all_documents(self) -> list[RAGDocument]:
        return list(self._documents.values())
