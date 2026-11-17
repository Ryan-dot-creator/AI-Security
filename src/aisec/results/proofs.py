"""Proof folders: the evidence the launch and check scripts keep (for example ~/scopegate-evidence/rc0.*).

Each folder is shown with the commit it names (manifest.txt, key=value lines) and its files, so every acceptance
check stays tied to the exact commit that produced it. Read-only, small text files only.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

MAX_BYTES = 512 * 1024
TEXT = {".txt", ".log", ".json", ".yaml", ".yml", ".md", ".csv", ".out", ".env"}
NEVER = {"lab.env", ".env"}          # generated credentials stay out of the dashboard, even if left behind


def _manifest(folder: Path) -> dict:
    path = folder / "manifest.txt"
    out = {}
    if path.is_file() and path.stat().st_size < 64 * 1024:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, sep, value = line.partition("=")
            if sep and key.strip():
                out[key.strip()] = value.strip()
    return out


def folder_id(path: Path) -> str:
    return hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:12]


class Proofs:
    def __init__(self, roots: list[Path], expect_commit: str | None = None):
        self.roots = [Path(r).resolve() for r in roots]
        self.expect_commit = expect_commit

    def folders(self) -> dict[str, Path]:
        found = {}
        for root in self.roots:
            if root.is_dir():
                for child in sorted(root.iterdir()):
                    if child.is_dir() and not child.is_symlink():
                        found[folder_id(child)] = child.resolve()
        return found

    def files(self, folder: Path) -> list[dict]:
        out = []
        for p in sorted(folder.rglob("*")):
            if p.is_file() and not p.is_symlink() and p.name not in NEVER:
                rel = p.relative_to(folder).as_posix()
                out.append({"name": rel, "bytes": p.stat().st_size,
                            "viewable": p.suffix.lower() in TEXT and p.stat().st_size <= MAX_BYTES})
        return out

    def listing(self) -> list[dict]:
        rows = []
        for fid, folder in self.folders().items():
            manifest = _manifest(folder)
            commit = manifest.get("commit", "")
            rows.append({"id": fid, "label": folder.name, "path": str(folder), "manifest": manifest,
                         "commit": commit or None, "mtime": folder.stat().st_mtime,
                         "pinned": bool(self.expect_commit) and commit == self.expect_commit,
                         "files": self.files(folder)})
        return sorted(rows, key=lambda r: -r["mtime"])

    def read(self, fid: str, name: str) -> str | None:
        folder = self.folders().get(fid)
        if folder is None:
            return None
        allowed = {f["name"] for f in self.files(folder) if f["viewable"]}
        if name not in allowed:                      # only names the listing offered: no path from the request
            return None
        return (folder / name).read_text(encoding="utf-8", errors="replace")
