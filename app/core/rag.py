from __future__ import annotations
from pathlib import Path
from typing import List, Tuple
import hashlib

import chromadb
from sentence_transformers import SentenceTransformer
from pypdf import PdfReader
from docx import Document

EMBED_MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2"

def get_embedder():
    return SentenceTransformer(EMBED_MODEL_NAME)

def get_client(db_dir: str):
    return chromadb.PersistentClient(path=db_dir)

def get_collection(db_dir: str, name: str = "course_kb"):
    client = get_client(db_dir)
    return client.get_or_create_collection(name=name)

def read_text_file(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="ignore")

def read_pdf_file(path: Path) -> str:
    reader = PdfReader(str(path))
    parts = []
    for page in reader.pages:
        parts.append(page.extract_text() or "")
    return "\n".join(parts)

def read_docx_file(path: Path) -> str:
    doc = Document(str(path))
    return "\n".join(p.text for p in doc.paragraphs)

def load_file_text(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {".txt", ".md", ".py", ".csv", ".json", ".yaml", ".yml", ".log"}:
        return read_text_file(path)
    if suffix == ".pdf":
        return read_pdf_file(path)
    if suffix == ".docx":
        return read_docx_file(path)
    return ""

def chunk_text(text: str, chunk_size: int = 900, overlap: int = 150) -> List[str]:
    text = text.strip()
    if not text:
        return []
    chunks = []
    start = 0
    while start < len(text):
        end = min(len(text), start + chunk_size)
        chunks.append(text[start:end])
        if end == len(text):
            break
        start = max(0, end - overlap)
    return chunks

def stable_id(source: str, idx: int, chunk: str) -> str:
    return hashlib.md5(f"{source}-{idx}-{chunk[:100]}".encode("utf-8")).hexdigest()

def ingest_paths(paths: List[Path], db_dir: str, collection_name: str = "course_kb") -> Tuple[int, int]:
    collection = get_collection(db_dir, collection_name)
    embedder = get_embedder()
    total_docs = 0
    total_chunks = 0

    for path in paths:
        text = load_file_text(path)
        if not text.strip():
            continue
        chunks = chunk_text(text)
        embeddings = embedder.encode(chunks).tolist()
        ids = [stable_id(str(path), i, chunk) for i, chunk in enumerate(chunks)]
        metadatas = [{"source": str(path), "chunk_index": i} for i, _ in enumerate(chunks)]
        collection.upsert(ids=ids, documents=chunks, embeddings=embeddings, metadatas=metadatas)
        total_docs += 1
        total_chunks += len(chunks)
    return total_docs, total_chunks

def retrieve(query: str, db_dir: str, collection_name: str = "course_kb", top_k: int = 4):
    collection = get_collection(db_dir, collection_name)
    embedder = get_embedder()
    q = embedder.encode([query]).tolist()
    results = collection.query(query_embeddings=q, n_results=top_k)
    docs = results.get("documents", [[]])[0]
    metas = results.get("metadatas", [[]])[0]
    return list(zip(docs, metas))

def build_context(query: str, db_dir: str, collection_name: str = "course_kb", top_k: int = 4) -> str:
    hits = retrieve(query, db_dir, collection_name, top_k)
    parts = []
    for i, (doc, meta) in enumerate(hits, start=1):
        parts.append(
            f"[Context {i} | source={meta.get('source', 'unknown')} | chunk={meta.get('chunk_index', '?')}]\n{doc}"
        )
    return "\n\n".join(parts)
