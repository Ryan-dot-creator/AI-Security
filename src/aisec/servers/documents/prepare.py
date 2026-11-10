"""Download the pinned embedding model during image build, then fingerprint its files."""

import hashlib
import json
from pathlib import Path

from aisec.common.config import ROOT, settings
from aisec.servers.documents.index import MODEL


def verify_cache() -> None:
    cache = Path(settings.embedding_cache_dir)
    manifest = json.loads((cache / "scopegate-embedding-manifest.json").read_text())
    pinned = json.loads((ROOT / "lab/embedding_artifacts.json").read_text())
    snapshots = {key: value for key, value in manifest["files"].items() if "/snapshots/" in key}
    if manifest["model"] != MODEL or snapshots != pinned["files"] or manifest["dimension"] != 384:
        raise RuntimeError("embedding model differs from manifest")
    for relative, digest in manifest["files"].items():
        if hashlib.sha256((cache / relative).read_bytes()).hexdigest() != digest:
            raise RuntimeError("embedding cache differs from manifest")


def main():
    from fastembed import TextEmbedding
    cache = Path(settings.embedding_cache_dir)
    model = TextEmbedding(model_name=MODEL, cache_dir=str(cache), threads=2)
    vector = next(iter(model.embed(["ScopeGate document retrieval preparation"])))
    if len(vector) != 384:
        raise RuntimeError("unexpected embedding dimension")
    files = {
        str(path.relative_to(cache)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(cache.rglob("*"))
        if path.is_file() and path.suffix in {".onnx", ".json", ".txt", ".bin"}
        and path.name != "scopegate-embedding-manifest.json"
    }
    if not any(name.endswith(".onnx") for name in files):
        raise RuntimeError("embedding preparation has no model weights")
    (cache / "scopegate-embedding-manifest.json").write_text(json.dumps(
        {"model": MODEL, "dimension": 384, "files": files}, indent=2, sort_keys=True) + "\n")
    verify_cache()
    print(f"Prepared {MODEL}; fingerprinted {len(files)} files")


if __name__ == "__main__":
    main()
