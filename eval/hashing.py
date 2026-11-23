"""Line-ending-independent SHA-256 for text files that are verified across machines.

On Windows, Python writes text files with CRLF and git (``core.autocrlf``) converts line endings on checkout, so a raw
byte hash of a text file depends on the machine. Text files are therefore hashed after CRLF -> LF normalisation.
Exact-byte hashes (``hashlib.sha256(path.read_bytes())``) are kept only for files written as bytes (the corpus
``*.jsonl`` splits) and for binary files (models, parquet). See ``.gitattributes``.
"""
from __future__ import annotations

import hashlib
from pathlib import Path


def text_sha256(path: str | Path) -> str:
    """SHA-256 of a text file's bytes with every CRLF replaced by LF."""
    return hashlib.sha256(Path(path).read_bytes().replace(b"\r\n", b"\n")).hexdigest()
