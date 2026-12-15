"""Detection engine: Microsoft Presidio with the small English spaCy model, plus PrivacyLens recognizers.

Detection runs locally in the web process: no document text leaves the server here.

* Pattern recognizers (Presidio built-ins and ``recognizers.RULES``): emails, phone numbers, payment cards (Luhn),
  IBANs (checksum), NHS numbers (checksum), US SSNs, UK NI numbers, postcodes, IP addresses, crypto wallets,
  API keys, tokens, passwords, private keys, connection-string credentials, dates of birth, street addresses,
  sort codes, account numbers and SWIFT codes.
* Named entity recognition (spaCy ``en_core_web_sm``): person names and place names, English only. If the model
  is not installed or NER_ENABLED=false, the engine runs in pattern-only mode and says so.
* Workspace custom patterns are matched in the isolated parser process and merged here.

Scores are heuristic confidences, not probabilities. Every finding must be reviewed.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from app.config import get_settings
from app.detection.categories import entity_info
from app.documents.segments import Extracted, Segment

log = logging.getLogger("privacylens.detection")

# Presidio and spaCy log matched text and context words at DEBUG/INFO level. Document content must never reach
# the logs, whatever LOG_LEVEL is, so their loggers are pinned to WARNING.
QUIET_LOGGERS = ("presidio-analyzer", "presidio_analyzer", "presidio-anonymizer", "spacy", "pymupdf", "fitz")


def quiet_third_party_loggers() -> None:
    for name in QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)


quiet_third_party_loggers()

BATCH_CHARS = 8000
SEPARATOR = "\n\n"

PRESIDIO_ENTITY_MAP = {
    "UK_POSTCODE": "POSTCODE",
    "CRYPTO": "CRYPTO_WALLET",
    "NHS": "UK_NHS",
}
CHECKSUM_RECOGNIZERS = {"CreditCardRecognizer", "IbanRecognizer", "NhsRecognizer", "CryptoRecognizer"}
NER_RECOGNIZERS = {"SpacyRecognizer"}
SECRET_PRIORITY = {"secret": 3, "financial": 2, "identity": 2, "contact": 1, "location": 0, "custom": 2}


@dataclass
class Detected:
    segment_id: str
    start: int
    end: int
    text: str
    entity_type: str
    score: float
    method: str
    recognizer: str
    explanation: str
    context: str
    location: dict[str, Any]
    label: str


@dataclass
class EngineInfo:
    ner: bool
    model: str | None
    mode: str
    recognizers: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- Presidio setup


def _make_nlp_engine(ner_enabled: bool, model_name: str) -> tuple[Any, bool]:
    import spacy
    from presidio_analyzer.nlp_engine import NerModelConfiguration, SpacyNlpEngine

    ner_config = NerModelConfiguration(
        model_to_presidio_entity_mapping={
            "PERSON": "PERSON",
            "PER": "PERSON",
            "GPE": "LOCATION",
            "LOC": "LOCATION",
            "FAC": "LOCATION",
        },
        labels_to_ignore=[
            "ORG",
            "ORGANIZATION",
            "CARDINAL",
            "DATE",
            "TIME",
            "MONEY",
            "PERCENT",
            "QUANTITY",
            "ORDINAL",
            "NORP",
            "EVENT",
            "WORK_OF_ART",
            "LAW",
            "LANGUAGE",
            "PRODUCT",
        ],
        low_score_entity_names=[],
    )

    class LocalSpacyEngine(SpacyNlpEngine):
        """Never downloads models at runtime; falls back to a blank pipeline (no NER)."""

        def load(self) -> None:
            self.nlp = {"en": nlp}  # type: ignore[assignment]

    have_model = False
    if ner_enabled and spacy.util.is_package(model_name):
        try:
            nlp = spacy.load(model_name, exclude=["parser"])
            have_model = True
        except Exception:  # pragma: no cover - broken install
            log.warning("spaCy model %s could not be loaded; running in pattern-only mode", model_name)
            nlp = spacy.blank("en")
    else:
        nlp = spacy.blank("en")
    engine = LocalSpacyEngine(
        models=[{"lang_code": "en", "model_name": model_name}], ner_model_configuration=ner_config
    )
    engine.load()
    return engine, have_model


@lru_cache(maxsize=1)
def _analyzer() -> tuple[Any, EngineInfo]:
    from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
    from presidio_analyzer.predefined_recognizers import (
        CreditCardRecognizer,
        CryptoRecognizer,
        EmailRecognizer,
        IbanRecognizer,
        IpRecognizer,
        NhsRecognizer,
        PhoneRecognizer,
        SpacyRecognizer,
        UkNinoRecognizer,
        UkPostcodeRecognizer,
        UsSsnRecognizer,
    )

    from app.detection.recognizers import build_rule_recognizers

    s = get_settings()
    nlp_engine, have_model = _make_nlp_engine(s.ner_enabled, s.spacy_model)
    registry = RecognizerRegistry(supported_languages=["en"])
    recognizers: list[Any] = [
        EmailRecognizer(),
        PhoneRecognizer(
            supported_regions=(
                "GB",
                "US",
                "CA",
                "IE",
                "DE",
                "FR",
                "ES",
                "IT",
                "NL",
                "PL",
                "UA",
                "IN",
                "AU",
                "BR",
            )
        ),
        CreditCardRecognizer(),
        IbanRecognizer(),
        IpRecognizer(),
        UsSsnRecognizer(),
        NhsRecognizer(),
        UkNinoRecognizer(),
        UkPostcodeRecognizer(),
        CryptoRecognizer(),
        *build_rule_recognizers(),
    ]
    if have_model:
        recognizers.append(SpacyRecognizer(supported_entities=["PERSON", "LOCATION"]))
    for recognizer in recognizers:
        registry.add_recognizer(recognizer)
    analyzer = AnalyzerEngine(registry=registry, nlp_engine=nlp_engine, supported_languages=["en"])
    info = EngineInfo(
        ner=have_model,
        model=s.spacy_model if have_model else None,
        mode="patterns+ner" if have_model else "patterns-only",
        recognizers=sorted({r.name for r in recognizers}),
    )
    log.info("detection engine ready (%s)", info.mode)
    return analyzer, info


_lock = threading.Lock()


def engine_info() -> EngineInfo:
    return _analyzer()[1]


def supported_entities() -> list[str]:
    from app.detection.categories import ENTITIES

    info = engine_info()
    return [e for e in ENTITIES if info.ner or e not in ("PERSON", "LOCATION")]


def warm_up() -> None:
    analyzer, _ = _analyzer()
    with _lock:
        analyzer.analyze(text="warm up john@example.com", language="en")


# --------------------------------------------------------------------------- helpers


def value_hash(value: str) -> str:
    """Keyed hash of a normalised value: groups identical values without storing them in the clear."""
    from app.crypto import _derive, _master_keys

    key = _derive(_master_keys()[0], b"value-hash")
    normal = " ".join(value.split()).lower()
    return hmac.new(key, normal.encode("utf-8"), hashlib.sha256).hexdigest()


def mask(value: str, entity_type: str) -> str:
    """A preview that does not reveal the value."""
    v = " ".join(value.split())
    if entity_type == "EMAIL_ADDRESS" and "@" in v:
        local, _, domain = v.partition("@")
        host, dot, tld = domain.rpartition(".")
        return f"{local[:1]}***@{(host or domain)[:1]}***{dot}{tld if dot else ''}"[:120]
    if entity_type == "PERSON":
        return " ".join(f"{w[:1]}{'*' * min(6, max(2, len(w) - 1))}" for w in v.split()[:4])[:120]
    if entity_type in (
        "CREDIT_CARD",
        "IBAN_CODE",
        "BANK_ACCOUNT",
        "PHONE_NUMBER",
        "US_SSN",
        "UK_NINO",
        "UK_NHS",
    ):
        digits = re.sub(r"\s", "", v)
        return (
            f"{'•' * min(8, max(3, len(digits) - 4))}{digits[-4:]}" if len(digits) > 6 else "•" * len(digits)
        )
    if entity_type in (
        "API_KEY",
        "ACCESS_TOKEN",
        "PASSWORD",
        "PRIVATE_KEY",
        "CONNECTION_STRING",
        "HIGH_ENTROPY_SECRET",
    ):
        return f"{v[:4]}… ({len(v)} characters)" if len(v) > 10 else "•" * len(v)
    if len(v) <= 4:
        return "•" * len(v)
    return f"{v[:2]}{'•' * min(10, len(v) - 4)}{v[-2:]}"[:120]


def _context(text: str, start: int, end: int, width: int = 50) -> str:
    left = text[max(0, start - width) : start]
    right = text[end : end + width]
    return f"{left}⟦{text[start:end]}⟧{right}"


def _rects(segment: Segment, start: int, end: int) -> list[list[float]]:
    if not segment.boxes:
        return []
    from app.documents.redact import _rects_for

    return [[round(c, 2) for c in r] for r in _rects_for(segment, start, end)]


def _location(segment: Segment, start: int, end: int) -> tuple[dict[str, Any], str]:
    loc = dict(segment.location)
    loc.update({"segment": segment.id, "start": start, "end": end})
    label = segment.label
    if segment.boxes:
        loc["rects"] = _rects(segment, start, end)
    if loc.get("kind") == "text":
        line = int(loc.get("first_line", 0)) + segment.text.count("\n", 0, start) + 1
        loc["line"] = line
        label = f"Line {line}"
    elif loc.get("kind") == "paragraph":
        pass
    return loc, label


def _ner_plausible(entity_type: str, value: str) -> bool:
    if entity_type not in ("PERSON", "LOCATION"):
        return True
    v = value.strip()
    if len(v) < 3 or any(c.isdigit() for c in v) or "@" in v or "/" in v or "=" in v or "_" in v:
        return False
    if v.isupper() and len(v) <= 4:
        return False
    return any(c.isalpha() for c in v) and not v.islower()


def _resolve(items: list[Detected]) -> list[Detected]:
    """Remove overlaps: keep the strongest finding for each region (score, then category, then length).

    A longer finding replaces the shorter ones it fully contains when its score is close (within 0.25), so
    "221B Baker Street" wins over "Baker" recognised as a name.
    """
    ordered = sorted(
        items,
        key=lambda d: (-d.score, -SECRET_PRIORITY.get(entity_info(d.entity_type)[0], 1), -(d.end - d.start)),
    )
    kept: list[Detected] = []
    for d in ordered:
        overlapping = [
            k for k in kept if k.segment_id == d.segment_id and d.start < k.end and k.start < d.end
        ]
        if not overlapping:
            kept.append(d)
            continue
        contains_all = all(
            d.start <= k.start and k.end <= d.end and (k.end - k.start) < (d.end - d.start)
            for k in overlapping
        )
        if contains_all and d.score >= max(k.score for k in overlapping) - 0.25:
            for k in overlapping:
                kept.remove(k)
            kept.append(d)
    return sorted(kept, key=lambda d: (d.segment_id, d.start))


CONTEXT_BOOST: dict[str, tuple[tuple[str, ...], float]] = {
    "PHONE_NUMBER": (
        ("phone", "tel", "call", "mobile", "cell", "fax", "contact", "whatsapp", "number", "ring"),
        0.3,
    ),
    "POSTCODE": (("address", "postcode", "post code", "zip", "postal"), 0.25),
    "PERSON": (
        ("name", "dear", "mr", "mrs", "ms", "dr", "signed", "employee", "customer", "patient", "contact"),
        0.1,
    ),
    "IP_ADDRESS": (("ip", "address", "host", "client"), 0.15),
}


def _boost(entity: str, score: float, batch_text: str, start: int) -> float:
    words, boost = CONTEXT_BOOST.get(entity, ((), 0.0))
    if not words:
        return score
    window = batch_text[max(0, start - 50) : start].lower()
    if any(re.search(rf"\b{re.escape(w)}\b", window) for w in words):
        score = min(1.0, score + boost)
    if entity == "PHONE_NUMBER" and batch_text[start : start + 1] == "+":
        score = max(score, 0.7)
    return score


# --------------------------------------------------------------------------- detection


def _method(result: Any) -> tuple[str, str]:
    meta = result.recognition_metadata or {}
    name = str(meta.get("recognizer_name") or "")
    if "privacylens_method" in meta:
        return str(meta["privacylens_method"]), name
    if name in NER_RECOGNIZERS:
        return "ner", name
    if name in CHECKSUM_RECOGNIZERS:
        return "checksum", name
    return "regex", name


def _explanation(method: str, recognizer: str, result: Any) -> str:
    explanation = getattr(result, "analysis_explanation", None)
    text = getattr(explanation, "textual_explanation", None) if explanation else None
    if method == "ner":
        return "Recognised by the spaCy English language model (en_core_web_sm). Names and places are often ambiguous: check the context."
    if method == "checksum":
        return f"Matched by {recognizer} and passed its checksum validation."
    if text:
        return str(text)
    return f"Matched by {recognizer}."


_URL_CREDENTIALS_BEFORE = re.compile(r"://[^\s/@:]*:?$")


def detect(
    extracted: Extracted,
    *,
    threshold: float,
    disabled_entities: set[str],
    progress: Callable[[float], None] | None = None,
) -> list[Detected]:
    analyzer, _info = _analyzer()
    entities = [e for e in supported_entities() if e not in disabled_entities]
    available = set(analyzer.get_supported_entities("en"))
    presidio_entities = sorted(
        ({e for e in entities} | {k for k, v in PRESIDIO_ENTITY_MAP.items() if v in entities}) & available
    )
    segments = {s.id: s for s in extracted.segments}
    results: list[Detected] = []

    # Batch segments into larger texts: far fewer NLP calls for spreadsheets and short paragraphs.
    batches: list[list[tuple[Segment, int]]] = []
    current: list[tuple[Segment, int]] = []
    size = 0
    for segment in extracted.segments:
        piece = len(segment.prefix) + len(segment.text) + len(SEPARATOR)
        if current and size + piece > BATCH_CHARS:
            batches.append(current)
            current, size = [], 0
        current.append((segment, size))
        size += piece
    if current:
        batches.append(current)

    total = max(1, len(batches))
    for index, batch in enumerate(batches):
        text = "".join(seg.prefix + seg.text + SEPARATOR for seg, _ in batch)
        with _lock:
            found = analyzer.analyze(
                text=text, language="en", entities=presidio_entities, score_threshold=0.0
            )
        for result in found:
            entity = PRESIDIO_ENTITY_MAP.get(result.entity_type, result.entity_type)
            if entity in disabled_entities:
                continue
            for segment, base in batch:
                text_start = base + len(segment.prefix)
                text_end = text_start + len(segment.text)
                if result.start >= text_start and result.end <= text_end:
                    start, end = result.start - text_start, result.end - text_start
                    break
            else:
                continue  # in a column-header prefix or across two segments
            while end > start and segment.text[end - 1] in " \t\r\n,;":
                end -= 1
            while start < end and segment.text[start] in " \t\r\n":
                start += 1
            value = segment.text[start:end]
            if not value.strip() or not _ner_plausible(entity, value):
                continue
            if entity == "EMAIL_ADDRESS" and _URL_CREDENTIALS_BEFORE.search(segment.text, 0, start):
                continue  # "scheme://user:password@host" is a credential, reported by the connection-string rule
            score = _boost(entity, float(result.score), text, result.start)
            if entity == "LOCATION":
                score = min(score, 0.6)
            method, recognizer = _method(result)
            loc, label = _location(segment, start, end)
            results.append(
                Detected(
                    segment_id=segment.id,
                    start=start,
                    end=end,
                    text=value,
                    entity_type=entity,
                    score=round(score, 3),
                    method=method,
                    recognizer=recognizer,
                    explanation=_explanation(method, recognizer, result),
                    context=_context(segment.text, start, end),
                    location=loc,
                    label=label,
                )
            )
        if progress:
            progress((index + 1) / total)

    for seg_id, start, end, entity, score, name in extracted.custom_matches:
        custom_segment = segments.get(seg_id)
        if custom_segment is None or entity in disabled_entities:
            continue
        value = custom_segment.text[start:end]
        if not value.strip():
            continue
        loc, label = _location(custom_segment, start, end)
        results.append(
            Detected(
                segment_id=seg_id,
                start=start,
                end=end,
                text=value,
                entity_type=entity,
                score=round(score, 3),
                method="custom",
                recognizer=f"Custom: {name}",
                explanation=f"Matched the workspace pattern '{name}'.",
                context=_context(custom_segment.text, start, end),
                location=loc,
                label=label,
            )
        )

    results = [r for r in results if r.score >= threshold]
    resolved = _resolve(results)
    for r in resolved:
        if segments[r.segment_id].removed_on_export:
            r.explanation += " This part (metadata or comments) is removed from every redacted export."
    return resolved


def recommended_action(entity_type: str, score: float, method: str) -> str:
    _, _, default = entity_info(entity_type)
    if method in ("ai",):
        return "review"
    if score < 0.5:
        return "review"
    if default == "redact" and entity_type in ("PHONE_NUMBER", "EMAIL_ADDRESS") and score < 0.7:
        return "review"
    return default


# Public names for the routers (manual findings and AI suggestions locate text the same way scans do).
context_window = _context
location_for = _location
