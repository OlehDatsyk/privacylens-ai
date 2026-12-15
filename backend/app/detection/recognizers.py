"""Custom Presidio recognizers: secrets, credentials, dates of birth, addresses and financial identifiers.

Each recognizer supports capture groups (only the secret part of ``password = hunter2`` is reported), optional
validators (entropy, placeholder rejection) and context words that raise the score when they appear shortly before
the match (or in the column header of a spreadsheet cell).
"""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from presidio_analyzer import AnalysisExplanation, EntityRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpArtifacts

CONTEXT_WINDOW = 60


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for c in value:
        counts[c] = counts.get(c, 0) + 1
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


_PLACEHOLDER = re.compile(
    r"^(\*+|x+|X+|\.+|-+|_+|#+|<[^>]*>|\{\{?[^}]*\}\}?|\$\{[^}]*\}|%\([^)]*\)s|\[[^\]]*\]|"
    r"null|none|nil|true|false|undefined|redacted|example|placeholder|your[_-]?\w*|changeme_placeholder|"
    r"process\.env\.\w+|os\.environ.*|env\(.*\)|getenv.*)$",
    re.IGNORECASE,
)


def not_placeholder(value: str) -> bool:
    return not _PLACEHOLDER.match(value.strip().strip("'\""))


def entropy_at_least(threshold: float) -> Callable[[str], bool]:
    def check(value: str) -> bool:
        return shannon_entropy(value) >= threshold

    return check


def mixed_token(value: str) -> bool:
    classes = sum(
        [any(c.islower() for c in value), any(c.isupper() for c in value), any(c.isdigit() for c in value)]
    )
    return classes >= 2 and not value.isdigit() and shannon_entropy(value) >= 3.5


@dataclass
class Rule:
    name: str
    entity: str
    pattern: str
    score: float
    group: int = 0
    flags: int = 0
    context: tuple[str, ...] = ()
    context_boost: float = 0.35
    # When True the match is only reported if a context word is present.
    requires_context: bool = False
    validators: list[Callable[[str], bool]] = field(default_factory=list)
    method: str = "regex"


DATE = (
    r"(?:\d{1,2}[/.\-]\d{1,2}[/.\-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}|"
    r"\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?,?\s+(?:19|20)\d{2}|"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2})"
)
STREET_SUFFIX = (
    r"(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|Close|Way|Court|Ct|Place|Pl|Terrace|Crescent|Boulevard|"
    r"Blvd|Square|Sq|Gardens|Grove|Hill|Mews|Row|Walk|Parkway|Pkwy|Highway|Hwy)"
)

RULES: list[Rule] = [
    # ---------------------------------------------------------------- secrets and credentials
    Rule("AWS access key", "API_KEY", r"(?<![A-Z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Z0-9])", 0.95, group=1),
    Rule("Anthropic API key", "API_KEY", r"(?<![\w-])(sk-ant-[A-Za-z0-9_\-]{20,})", 0.97, group=1),
    Rule(
        "OpenAI API key",
        "API_KEY",
        r"(?<![\w-])(sk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_\-]{20,})",
        0.9,
        group=1,
        validators=[mixed_token],
    ),
    Rule("Google API key", "API_KEY", r"(?<![\w-])(AIza[0-9A-Za-z_\-]{35})(?![\w-])", 0.95, group=1),
    Rule("Stripe key", "API_KEY", r"(?<!\w)((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})", 0.95, group=1),
    Rule(
        "GitHub token",
        "ACCESS_TOKEN",
        r"(?<!\w)(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})",
        0.97,
        group=1,
    ),
    Rule("Slack token", "ACCESS_TOKEN", r"(?<!\w)(xox[abprs]-[A-Za-z0-9\-]{10,})", 0.95, group=1),
    Rule(
        "JSON Web Token",
        "ACCESS_TOKEN",
        r"(?<![\w-])(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})",
        0.9,
        group=1,
    ),
    Rule(
        "Bearer token",
        "ACCESS_TOKEN",
        r"(?i)\bbearer\s+([A-Za-z0-9._~+/\-]{20,}=*)",
        0.85,
        group=1,
        validators=[not_placeholder],
    ),
    Rule(
        "Private key",
        "PRIVATE_KEY",
        r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]+?"
        r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)",
        0.99,
        group=1,
    ),
    Rule(
        "Credentials in URL",
        "CONNECTION_STRING",
        r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"]{1,100}:([^\s@/'\"]{3,200})@[\w.\-]+",
        0.9,
        group=1,
        validators=[not_placeholder],
    ),
    Rule(
        "Password assignment",
        "PASSWORD",
        r"(?i)\b(?:password|passwd|pwd|pass(?:phrase|code)?|secret|client[_\- ]?secret|api[_\- ]?key|"
        r"access[_\- ]?key|secret[_\- ]?key|auth[_\- ]?token|access[_\- ]?token|token)\b[\"']?\s*(?:[:=]|=>)\s*"
        r"[\"']?([^\s\"',;]{6,200})",
        0.75,
        group=1,
        validators=[not_placeholder],
    ),
    # "The password is Tr0ub4dor&3": prose needs a value that looks like a password (not an ordinary word).
    Rule(
        "Password in prose",
        "PASSWORD",
        r"(?i)\b(?:password|passcode|passphrase|pin)\s+(?:is|was|=|:)\s+[\"']?([^\s\"',;]{6,100})",
        0.65,
        group=1,
        validators=[not_placeholder, lambda v: any(not c.isalpha() for c in v.rstrip(".!?"))],
    ),
    Rule(
        "High-entropy string",
        "HIGH_ENTROPY_SECRET",
        r"(?<![\w/+=-])([A-Za-z0-9+/_\-]{32,}={0,2})(?![\w/+=-])",
        0.3,
        group=1,
        validators=[mixed_token, entropy_at_least(4.2)],
        context=("key", "token", "secret", "credential", "password", "auth", "signature", "apikey"),
        context_boost=0.35,
    ),
    # ---------------------------------------------------------------- contact
    # The validated phone recognizer (python-phonenumbers) rejects numbers outside allocated ranges. These two rules
    # catch formatted numbers next to a phone context word, and any "+<country code>" number.
    Rule(
        "Phone number near context",
        "PHONE_NUMBER",
        r"(?<![\w+])((?:\+\d{1,3}[\s.\-]?)?\(?\d{2,5}\)?(?:[\s.\-]?\d{2,4}){2,4})(?![\w])",
        0.6,
        group=1,
        requires_context=True,
        context=("phone", "tel", "telephone", "mobile", "cell", "call", "fax", "whatsapp", "contact number"),
        context_boost=0.0,
        method="context",
        validators=[lambda v: 9 <= sum(c.isdigit() for c in v) <= 15],
    ),
    Rule(
        "International phone number",
        "PHONE_NUMBER",
        r"(?<![\w+])(\+\d{1,3}(?:[\s.\-]?\(?\d{1,5}\)?){2,5})(?![\w])",
        0.55,
        group=1,
        validators=[lambda v: 9 <= sum(c.isdigit() for c in v) <= 15],
    ),
    # ---------------------------------------------------------------- identity
    Rule(
        "Date of birth",
        "DATE_OF_BIRTH",
        rf"(?i)({DATE})",
        0.8,
        group=1,
        requires_context=True,
        context=(
            "date of birth",
            "birth date",
            "birthdate",
            "born",
            "dob",
            "d.o.b",
            "birthday",
            "geboren",
            "né le",
            "née le",
            "fecha de nacimiento",
            "data di nascita",
        ),
        context_boost=0.0,
        method="context",
    ),
    # ---------------------------------------------------------------- location
    Rule(
        "Street address",
        "STREET_ADDRESS",
        rf"\b(\d{{1,5}}[A-Za-z]?,?\s+(?:[A-Z][a-z]+\s+){{1,4}}{STREET_SUFFIX}\b\.?"
        r"(?:,?\s+(?:[A-Z][a-z]+\s?){1,3})?)",
        0.7,
        group=1,
    ),
    Rule(
        "US ZIP code",
        "POSTCODE",
        r"\b(?:[A-Z]{2})\s+(\d{5}(?:-\d{4})?)\b",
        0.5,
        group=1,
        context=("zip", "address", "state"),
        context_boost=0.2,
    ),
    # ---------------------------------------------------------------- financial
    Rule(
        "UK sort code",
        "UK_SORT_CODE",
        r"(?<![\d-])(\d{2}-\d{2}-\d{2})(?![\d-])",
        0.7,
        group=1,
        requires_context=True,
        context=("sort code", "sort-code", "sortcode", "bank"),
        context_boost=0.0,
        method="context",
    ),
    Rule(
        "Bank account number",
        "BANK_ACCOUNT",
        r"(?<![\d-])(\d{8,12})(?![\d-])",
        0.65,
        group=1,
        requires_context=True,
        context=(
            "account number",
            "account no",
            "acct",
            "acc no",
            "a/c",
            "bank account",
            "kontonummer",
            "numéro de compte",
        ),
        context_boost=0.0,
        method="context",
    ),
    Rule(
        "SWIFT/BIC",
        "SWIFT_BIC",
        r"(?<![A-Z0-9])([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?![A-Z0-9])",
        0.65,
        group=1,
        requires_context=True,
        context=("swift", "bic"),
        context_boost=0.0,
        method="context",
    ),
]


class RuleRecognizer(EntityRecognizer):
    """A Presidio recognizer for one ``Rule``."""

    def __init__(self, rule: Rule) -> None:
        self.rule = rule
        self.regex = re.compile(rule.pattern, rule.flags)
        self.display_name = f"PrivacyLens:{rule.name}"
        super().__init__(
            supported_entities=[rule.entity],
            name=self.display_name,
            supported_language="en",
            version="1.0",
            context=[],  # context is scored here, not by Presidio's enhancer (no double boost)
        )

    def load(self) -> None:
        return None

    def _has_context(self, text: str, start: int) -> bool:
        window = text[max(0, start - CONTEXT_WINDOW) : start].lower()
        return any(word in window for word in self.rule.context)

    def analyze(
        self, text: str, entities: list[str], nlp_artifacts: NlpArtifacts | None = None
    ) -> list[RecognizerResult]:
        results: list[RecognizerResult] = []
        if self.rule.entity not in entities:
            return results
        for match in self.regex.finditer(text):
            start, end = match.span(self.rule.group)
            if end <= start:
                continue
            value = text[start:end]
            if not all(v(value) for v in self.rule.validators):
                continue
            score = self.rule.score
            context_found = bool(self.rule.context) and self._has_context(text, match.start())
            if self.rule.requires_context and not context_found:
                continue
            if context_found:
                score = min(1.0, score + self.rule.context_boost)
            explanation = AnalysisExplanation(
                recognizer=self.display_name,
                original_score=self.rule.score,
                pattern_name=self.rule.name,
                pattern="",
                textual_explanation=f"Matched the '{self.rule.name}' pattern"
                + (" with a nearby context word" if context_found else ""),
            )
            results.append(
                RecognizerResult(
                    entity_type=self.rule.entity,
                    start=start,
                    end=end,
                    score=score,
                    analysis_explanation=explanation,
                    recognition_metadata={
                        RecognizerResult.RECOGNIZER_NAME_KEY: self.display_name,
                        RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                        "privacylens_method": self.rule.method,
                    },
                )
            )
        return results


def build_rule_recognizers() -> list[RuleRecognizer]:
    return [RuleRecognizer(rule) for rule in RULES]
