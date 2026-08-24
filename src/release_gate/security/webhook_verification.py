"""VCS webhook signature verification (GitHub-style HMAC-SHA256).

Defends against the "forged webhook" leg of the threat model
(docs/THREAT_MODEL.md): without this check, anyone who can reach the
gate-evaluation webhook endpoint could submit an arbitrary "clean scan"
payload for a commit_sha they do not control and push it through as
allow. Verification uses `hmac.compare_digest` for constant-time
comparison instead of `==`, which would leak timing information about how
many prefix bytes matched.
"""

from __future__ import annotations

import hashlib
import hmac


def compute_signature(payload: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(payload: bytes, secret: str, provided_signature: str | None) -> bool:
    if not provided_signature:
        return False
    expected = compute_signature(payload, secret)
    return hmac.compare_digest(expected, provided_signature)
