"""Precedent-lookup tool used by the Risk Scoring Agent: given a finding's
CVE/rule id, retrieve the most similar past waiver precedents from the RAG
store and adapt them into `PrecedentMatch` objects. Retrieval only informs
the narrative attached to a `RiskScoreBreakdown` -- see
agents/risk_scoring_agent.py and docs/adr/0001 for why this can never
influence the deterministic decision itself.
"""

from __future__ import annotations

from release_gate.rag.vector_store import RAGStore, cosine_similarity, embed_text
from release_gate.tools.models import PrecedentMatch


def search_precedents(
    store: RAGStore, cve_id_or_rule: str, k: int = 3
) -> tuple[PrecedentMatch, ...]:
    query_vec = embed_text(cve_id_or_rule)
    hits = store.search(cve_id_or_rule, k=k, doc_type="waiver_precedent")
    matches = []
    for doc in hits:
        similarity = cosine_similarity(query_vec, doc.embedding)
        matches.append(
            PrecedentMatch(
                waiver_id=doc.metadata.get("source", doc.doc_id),
                cve_id_or_rule=cve_id_or_rule,
                justification=doc.text[:300],
                outcome=_infer_outcome(doc.text),
                similarity=round(similarity, 4),
            )
        )
    return tuple(matches)


def _infer_outcome(text: str) -> str:
    lowered = text.lower()
    if "expired" in lowered and "remediat" not in lowered:
        return "expired_without_remediation"
    if "remediated" in lowered:
        return "remediated"
    if "revoked" in lowered:
        return "revoked"
    if "approved" in lowered:
        return "approved"
    return "unknown"
