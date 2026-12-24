"""Canonical JSON and SHA-256 helpers.

The encoding approximates RFC 8785 (JSON Canonicalization Scheme). It differs in
number formatting and in key order for characters outside the Basic Multilingual
Plane, so hashed content should avoid floats. The diary's ``duration_ms`` is the
one exception, and is rounded to 3 decimals before hashing.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
