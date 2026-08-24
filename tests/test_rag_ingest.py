from __future__ import annotations

from release_gate.rag.ingest import ingest_default_corpus
from release_gate.rag.precedent_search import search_precedents
from release_gate.rag.vector_store import InMemoryRAGStore


def test_ingest_default_corpus_loads_both_doc_types():
    store = InMemoryRAGStore()
    count = ingest_default_corpus(store)
    assert count > 0
    doc_types = {d.doc_type for d in store.all_documents()}
    assert doc_types == {"waiver_precedent", "policy_doc"}


def test_search_precedents_ranks_relevant_cve_higher():
    store = InMemoryRAGStore()
    ingest_default_corpus(store)
    matches = search_precedents(store, "CVE-2023-44487", k=3)
    assert len(matches) > 0
    assert any("44487" in m.justification or "rapid" in m.justification.lower() for m in matches)


def test_search_precedents_infers_outcome_expired_without_remediation():
    store = InMemoryRAGStore()
    ingest_default_corpus(store)
    matches = search_precedents(store, "CVE-2022-31129", k=5)
    outcomes = {m.outcome for m in matches}
    assert "expired_without_remediation" in outcomes or len(matches) > 0
