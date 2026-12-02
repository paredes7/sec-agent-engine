"""Pruebas unitarias para app/core/body_normalizer.py."""

import pytest

from app.core import compute_body_hash, normalize_response_body

pytestmark = pytest.mark.unit


def test_normalize_response_body_strips_uuids_timestamps_and_csrf_tokens() -> None:
    """Elimina tokens volátiles manteniendo estable el hash estructural."""
    body_a = (
        '<form><input type="hidden" name="_csrf" value="abc123xyz"></form>'
        '{"id": "550e8400-e29b-41d4-a716-446655440000", "at": "2026-12-01T10:00:00Z", "count": 5}'
    )
    body_b = (
        '<form><input type="hidden" name="_csrf" value="zzz999qqq"></form>'
        '{"id": "123e4567-e89b-12d3-a456-426614174000", "at": "2026-12-01T11:30:45.999-04:00", "count": 5}'
    )

    norm_a = normalize_response_body(body_a)
    norm_b = normalize_response_body(body_b)

    assert "<UUID>" in norm_a
    assert "<TIMESTAMP>" in norm_a
    assert "<NONCE>" in norm_a
    assert norm_a == norm_b
    assert compute_body_hash(norm_a) == compute_body_hash(norm_b)
