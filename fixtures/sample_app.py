"""Synthetic test fixture containing mixed weak classical and modern crypto usages."""

import hashlib


def legacy_digest(data: bytes) -> bytes:
    return hashlib.md5(data).digest()


def modern_digest(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()
