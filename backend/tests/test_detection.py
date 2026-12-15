"""Detection accuracy on controlled, synthetic fixtures: true positives, false positives, known false negatives,
thresholds, disabled types, custom patterns and multilingual text.

These tests document behaviour; they do not prove complete detection. No detector finds everything.
"""

from __future__ import annotations

import pytest

from app.detection import engine
from app.detection.categories import entity_info
from app.documents.segments import Extracted, Segment
from tests.fixtures import HARMLESS, PII, body_text


def _detect(
    text: str, threshold: float = 0.4, disabled: set[str] | None = None, **kw: object
) -> list[engine.Detected]:
    seg = Segment(id="txt:0", text=text, label="Text", location={"kind": "text", "first_line": 0})
    return engine.detect(
        Extracted(segments=[seg], **kw),  # type: ignore[arg-type]
        threshold=threshold,
        disabled_entities=disabled or set(),
    )


def _types_for(found: list[engine.Detected], value: str) -> set[str]:
    return {f.entity_type for f in found if value in f.text or f.text in value}


@pytest.fixture(scope="module")
def record() -> list[engine.Detected]:
    return _detect(body_text())


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("person", {"PERSON"}),
        ("email", {"EMAIL_ADDRESS"}),
        ("phone", {"PHONE_NUMBER"}),
        ("card", {"CREDIT_CARD"}),
        ("iban", {"IBAN_CODE"}),
        ("api_key", {"API_KEY"}),
        ("aws_key", {"API_KEY", "ACCESS_TOKEN"}),
        ("password", {"PASSWORD"}),
        ("nino", {"UK_NINO"}),
        ("dob", {"DATE_OF_BIRTH"}),
        ("address", {"STREET_ADDRESS"}),
    ],
)
def test_true_positives(record: list[engine.Detected], key: str, expected: set[str]) -> None:
    types = _types_for(record, PII[key])
    assert types & expected, f"{key} not detected as {expected}; got {types}"


def test_findings_carry_confidence_category_method_and_position(record: list[engine.Detected]) -> None:
    text = body_text()
    for f in record:
        assert 0 < f.score <= 1
        assert text[f.start : f.end] == f.text, "positions must point at the exact text"
        assert entity_info(f.entity_type)[0] in {
            "contact",
            "identity",
            "location",
            "financial",
            "secret",
            "custom",
        }
        assert f.method in {"regex", "checksum", "ner", "context", "custom"}
        assert f.explanation
        assert f.location["segment"] == "txt:0" and f.label.startswith("Line ")
        assert f.text == f.text.strip()


def test_harmless_lines_have_no_findings() -> None:
    found = _detect("\n".join(HARMLESS))
    assert [(f.entity_type, f.text) for f in found] == []


@pytest.mark.parametrize(
    "text",
    [
        "Order 12345678 shipped on 2024-06-11 with 3 parcels.",
        "The function returns 0x7fffffff when the buffer is full.",
        "See section 4.2.1 of the manual, page 118.",
        "Meeting at 10:30 in room 204, bring 15 copies.",
        "Git commit 3f2a9c1 fixed the build.",
        "UUID 123e4567-e89b-12d3-a456-426614174000 is the request id.",
    ],
)
def test_common_false_positive_traps(text: str) -> None:
    found = _detect(text)
    secrets = [
        f for f in found if entity_info(f.entity_type)[0] in ("secret", "financial") and f.score >= 0.6
    ]
    assert secrets == [], [(f.entity_type, f.text, f.score) for f in secrets]


def test_invalid_card_and_iban_checksums_are_not_reported_as_valid() -> None:
    found = _detect("Card 4111 1111 1111 1112 and IBAN GB00 WEST 1234 5698 7654 32 are typos.")
    assert not any(f.entity_type in ("CREDIT_CARD", "IBAN_CODE") for f in found)


def test_secrets_formats() -> None:
    text = (
        "GITHUB_TOKEN=ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0LXVzZXIifQ.c2lnbmF0dXJlLXZhbHVlLWZha2U\n"
        "DATABASE_URL=postgresql://app:S3cr3t-Pass@db.example.com:5432/app\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n"
    )
    found = _detect(text)
    types = {f.entity_type for f in found}
    assert {"ACCESS_TOKEN", "CONNECTION_STRING", "PRIVATE_KEY"} <= types | {"API_KEY"}
    assert any("ghp_" in f.text for f in found)
    assert any("S3cr3t-Pass" in f.text for f in found)


def test_threshold_filters_low_confidence(record: list[engine.Detected]) -> None:
    strict = _detect(body_text(), threshold=0.9)
    assert len(strict) < len(record)
    assert all(f.score >= 0.9 for f in strict)
    # Checksum-validated values survive a strict threshold.
    assert _types_for(strict, PII["card"]) & {"CREDIT_CARD"}


def test_disabled_entity_types_are_dropped() -> None:
    found = _detect(body_text(), disabled={"EMAIL_ADDRESS", "PERSON"})
    assert not any(f.entity_type in ("EMAIL_ADDRESS", "PERSON") for f in found)
    assert any(f.entity_type == "CREDIT_CARD" for f in found)


def test_phone_numbers_in_national_and_international_format() -> None:
    assert any(f.entity_type == "PHONE_NUMBER" for f in _detect("Ring 07700 900123 tomorrow."))
    assert any(f.entity_type == "PHONE_NUMBER" for f in _detect("Call +44 7700 900456 after six."))


def test_known_false_negative_spelled_out_numbers() -> None:
    """Values written in words are not detected. Documented limitation (see PROJECT_REVIEW.md)."""
    found = _detect("My number is oh seven seven double oh, nine hundred, one two three.")
    assert not any(f.entity_type == "PHONE_NUMBER" for f in found)


def test_street_address_is_not_split_by_person_names() -> None:
    found = _detect("She lives at 221B Baker Street, London NW1 6XE.")
    assert any(f.entity_type == "STREET_ADDRESS" and "Baker Street" in f.text for f in found)
    assert not any(f.entity_type == "PERSON" and f.text == "Baker" for f in found)


def test_multilingual_text_structured_identifiers_are_found() -> None:
    """Pattern and checksum detectors are language independent; the English NER model may miss non-English names."""
    text = (
        "Kontakt: anna.schmidt@example.de, IBAN DE89 3704 0044 0532 0130 00.\n"
        "Correo: lucia.gomez@example.es, tarjeta 5555 5555 5555 4444.\n"
        "Електронна пошта: olena@example.com.ua"
    )
    found = _detect(text)
    texts = {f.text for f in found}
    assert {"anna.schmidt@example.de", "lucia.gomez@example.es", "olena@example.com.ua"} <= texts
    assert any(f.entity_type == "IBAN_CODE" for f in found)
    assert any(f.entity_type == "CREDIT_CARD" for f in found)


def test_custom_pattern_matches_become_findings() -> None:
    text = "Employee EMP-004211 approved the request."
    seg = Segment(id="txt:0", text=text, label="Text", location={"kind": "text", "first_line": 0})
    start = text.index("EMP-")
    extracted = Extracted(
        segments=[seg], custom_matches=[("txt:0", start, start + 10, "EMPLOYEE_ID", 0.8, "Employee")]
    )
    found = engine.detect(extracted, threshold=0.4, disabled_entities=set())
    hit = [f for f in found if f.entity_type == "EMPLOYEE_ID"]
    assert hit and hit[0].text == "EMP-004211" and hit[0].method == "custom"


def test_value_hash_is_keyed_and_case_insensitive() -> None:
    assert engine.value_hash("Alice@Example.com") == engine.value_hash("alice@example.com")
    assert len(engine.value_hash("x")) == 64
    import hashlib

    assert engine.value_hash("alice@example.com") != hashlib.sha256(b"alice@example.com").hexdigest()


def test_masked_preview_hides_most_characters() -> None:
    masked = engine.mask(PII["email"], "EMAIL_ADDRESS")
    assert PII["email"] not in masked and "eleanor" not in masked.lower()
    masked_key = engine.mask(PII["api_key"], "API_KEY")
    assert PII["api_key"][4:12] not in masked_key and len(masked_key) < len(PII["api_key"])


def test_engine_reports_mode() -> None:
    info = engine.engine_info()
    assert info.mode in ("patterns+ner", "patterns-only")
