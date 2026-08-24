from __future__ import annotations

from release_gate.security.webhook_verification import compute_signature, verify_signature


def test_valid_signature_verifies():
    payload = b'{"commit_sha": "abc123"}'
    secret = "test-secret"
    signature = compute_signature(payload, secret)
    assert verify_signature(payload, secret, signature) is True


def test_tampered_payload_fails_verification():
    payload = b'{"commit_sha": "abc123"}'
    secret = "test-secret"
    signature = compute_signature(payload, secret)
    tampered = b'{"commit_sha": "malicious"}'
    assert verify_signature(tampered, secret, signature) is False


def test_missing_signature_fails():
    payload = b'{"commit_sha": "abc123"}'
    assert verify_signature(payload, "test-secret", None) is False


def test_wrong_secret_fails():
    payload = b'{"commit_sha": "abc123"}'
    signature = compute_signature(payload, "secret-a")
    assert verify_signature(payload, "secret-b", signature) is False
