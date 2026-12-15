"""Entity types, their categories, labels and default recommendations."""

from __future__ import annotations

from typing import Any

# entity_type -> (category, label, default recommended action)
ENTITIES: dict[str, tuple[str, str, str]] = {
    # contact
    "EMAIL_ADDRESS": ("contact", "Email address", "redact"),
    "PHONE_NUMBER": ("contact", "Phone number", "redact"),
    "IP_ADDRESS": ("contact", "IP address", "review"),
    # identity
    "PERSON": ("identity", "Person name", "review"),
    "DATE_OF_BIRTH": ("identity", "Date of birth", "redact"),
    "US_SSN": ("identity", "US Social Security number", "redact"),
    "UK_NHS": ("identity", "UK NHS number", "redact"),
    "UK_NINO": ("identity", "UK National Insurance number", "redact"),
    "UK_PASSPORT": ("identity", "UK passport number", "review"),
    # location
    "STREET_ADDRESS": ("location", "Street address", "redact"),
    "POSTCODE": ("location", "Postcode / ZIP code", "review"),
    "LOCATION": ("location", "Place name", "review"),
    # financial
    "CREDIT_CARD": ("financial", "Payment card number", "redact"),
    "IBAN_CODE": ("financial", "IBAN", "redact"),
    "UK_SORT_CODE": ("financial", "UK sort code", "redact"),
    "BANK_ACCOUNT": ("financial", "Bank account number", "redact"),
    "SWIFT_BIC": ("financial", "SWIFT / BIC code", "review"),
    "CRYPTO_WALLET": ("financial", "Crypto wallet address", "redact"),
    # secrets
    "API_KEY": ("secret", "API key", "redact"),
    "ACCESS_TOKEN": ("secret", "Access token", "redact"),
    "PASSWORD": ("secret", "Password or secret value", "redact"),
    "PRIVATE_KEY": ("secret", "Private key", "redact"),
    "CONNECTION_STRING": ("secret", "Credentials in a connection string", "redact"),
    "HIGH_ENTROPY_SECRET": ("secret", "Possible secret (random-looking string)", "review"),
}

CATEGORIES = {
    "contact": "Contact details",
    "identity": "Identity",
    "location": "Location",
    "financial": "Financial",
    "secret": "Secrets and credentials",
    "custom": "Custom patterns",
}

METHODS = {
    "regex": "Pattern match",
    "checksum": "Pattern match with checksum validation",
    "ner": "Named entity recognition (spaCy language model)",
    "context": "Pattern match confirmed by nearby context words",
    "custom": "Workspace custom pattern",
    "ai": "Suggested by AI",
    "manual": "Added by a reviewer",
}


def entity_info(entity_type: str) -> tuple[str, str, str]:
    return ENTITIES.get(entity_type, ("custom", entity_type.replace("_", " ").title(), "redact"))


def describe_entities() -> list[dict[str, Any]]:
    return [
        {"entity_type": k, "category": c, "label": label, "default_action": action}
        for k, (c, label, action) in ENTITIES.items()
    ]


def replacement_for(entity_type: str, style: str) -> str:
    if style == "redacted":
        return "[REDACTED]"
    if style == "mask":
        return "█████"
    return f"[{entity_type}]"
