#!/usr/bin/env python3
"""Verify or open the sealed pre-registered evaluation set (EV-10, EV-11).

    python tools/evaluation/seal.py verify
        checks evaluation/sealed/preregistered-v1.tar.gz.enc against docs/evaluation/registration-v1.json

    python tools/evaluation/seal.py open --key /path/to/PREREG-V1-KEY.txt --out /path/outside/repo
        decrypts, checks the plaintext hash, extracts. Only after the feature freeze (or the single recorded
        team review before C/D work). Record every opening in docs/evaluation/openings.md.

The passphrase is held by the team and never committed. Requires the openssl CLI.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import pathlib
import subprocess
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
ENC = ROOT / "evaluation" / "sealed" / "preregistered-v1.tar.gz.enc"
REG = ROOT / "docs" / "evaluation" / "registration-v1.json"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def verify() -> dict:
    reg = json.loads(REG.read_text())
    got = sha256(ENC.read_bytes())
    if got != reg["ciphertext_sha256"]:
        sys.exit(f"MISMATCH: ciphertext {got} != registered {reg['ciphertext_sha256']}")
    print(f"OK  ciphertext matches registration ({got[:16]}…), registered {reg['registered']}")
    return reg


def open_set(key: pathlib.Path, out: pathlib.Path) -> None:
    reg = verify()
    out = out.resolve()
    if out == ROOT or ROOT in out.parents:
        sys.exit("refusing to extract inside the repository: plaintext must never be committed")
    r = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000",
                        "-in", str(ENC), "-pass", f"file:{key}"], capture_output=True)
    if r.returncode != 0:
        sys.exit("decryption failed: wrong key or damaged file")
    plain = r.stdout
    if sha256(plain) != reg["plaintext_sha256"]:
        sys.exit("MISMATCH: decrypted content does not match the registered plaintext hash")
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tf:
        tf.extractall(out, filter="data")
    print(f"OK  plaintext matches registration ({reg['plaintext_sha256'][:16]}…); extracted to {out}")
    print("Record this opening (date, who, why) in docs/evaluation/openings.md.")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify")
    o = sub.add_parser("open")
    o.add_argument("--key", type=pathlib.Path, required=True)
    o.add_argument("--out", type=pathlib.Path, required=True)
    a = ap.parse_args()
    verify() if a.cmd == "verify" else open_set(a.key, a.out)


if __name__ == "__main__":
    main()
