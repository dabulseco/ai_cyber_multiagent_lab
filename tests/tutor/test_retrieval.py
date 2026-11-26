from core.tutor.retrieval import kb_first

hit = lambda d, flagged=False: {"text": "t", "source": "s.md", "flagged": flagged, "distance": d}


def test_close_hit_is_sufficient_and_far_hits_are_dropped():
    r = kb_first("q", lambda q: [hit(0.2), hit(0.9)])
    assert r.sufficient is True and len(r.hits) == 1 and r.best_distance == 0.2


def test_no_close_hit_is_insufficient():
    assert kb_first("q", lambda q: [hit(0.46)]).sufficient is False


def test_empty_knowledge_base_is_insufficient_not_an_error():
    r = kb_first("q", lambda q: [])
    assert r.sufficient is False and r.hits == [] and r.best_distance is None


def test_flagged_content_is_never_used():
    assert kb_first("q", lambda q: [hit(0.1, flagged=True)]).sufficient is False


def test_search_failure_is_insufficient_not_an_error():
    def boom(q):
        raise RuntimeError("chroma down")
    assert kb_first("q", boom).sufficient is False


def test_scored_retrieval_on_an_empty_instructor_kb_returns_nothing_without_embedding(tmp_path, monkeypatch):
    import core.rag as rag

    def no_embedding(texts):
        raise AssertionError("an empty knowledge base must not trigger an embedding call")
    monkeypatch.setattr(rag, "embed_texts", no_embedding)
    assert rag.retrieve_scored("anything", str(tmp_path / "db"), rag.INSTRUCTOR_COLLECTION) == []
    assert rag.get_collection(str(tmp_path / "db"), rag.INSTRUCTOR_COLLECTION).metadata["hnsw:space"] == "cosine"


def test_scored_retrieval_returns_distance_source_and_flag(tmp_path, monkeypatch):
    import core.rag as rag

    monkeypatch.setattr(rag, "embed_texts", lambda texts: [[1.0, 0.0] if "baseline" in t else [0.0, 1.0] for t in texts])
    db = str(tmp_path / "db")
    rag.get_collection(db, rag.INSTRUCTOR_COLLECTION).upsert(
        ids=["a", "b"], documents=["baseline first", "unrelated"], embeddings=[[1.0, 0.0], [0.0, 1.0]],
        metadatas=[{"source": "unit3.md", "flagged": False}, {"source": "x.md", "flagged": True}])
    hits = rag.retrieve_scored("what is a baseline", db, rag.INSTRUCTOR_COLLECTION, top_k=2)
    assert hits[0]["text"] == "baseline first" and hits[0]["source"] == "unit3.md" and hits[0]["flagged"] is False
    assert hits[0]["distance"] < 0.01 and hits[1]["distance"] > 0.9 and hits[1]["flagged"] is True


def test_threshold_is_configurable():
    assert kb_first("q", lambda q: [hit(0.6)], max_distance=0.7).sufficient is True
