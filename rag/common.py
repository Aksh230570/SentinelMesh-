"""
Shared RAG helpers: where the vector store lives and how text becomes vectors.

We compute embeddings ourselves (sentence-transformers, runs on your CPU, free) and
pass them to ChromaDB explicitly. That keeps the code independent of ChromaDB's
version-specific embedding-function wrappers.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

ATTACK_COLLECTION = "mitre_attack"
NVD_COLLECTION = "nvd_cve"
EMBED_MODEL = os.getenv("EMBED_MODEL", "all-MiniLM-L6-v2")

_model = None


def chroma_dir() -> Path:
    p = Path(os.getenv("CHROMA_DIR", "./data/knowledge/chroma"))
    return p if p.is_absolute() else (ROOT / p).resolve()


def get_client():
    import chromadb

    d = chroma_dir()
    d.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(d))


def embed(texts: list[str]) -> list[list[float]]:
    """Turn texts into normalised vectors (cosine similarity = dot product)."""
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer

        _model = SentenceTransformer(EMBED_MODEL)
    vectors = _model.encode(texts, normalize_embeddings=True, show_progress_bar=False)
    return vectors.tolist()