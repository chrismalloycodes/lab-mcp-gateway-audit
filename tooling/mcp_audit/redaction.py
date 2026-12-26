"""Secret redaction utilities ensuring raw secrets never appear in audit evidence."""
from __future__ import annotations

import re

SECRET_PATTERNS = [
    re.compile(r"(FAKE_(?:TOKEN|PAT|API_KEY|DB_PASS|SECRET|DCR_KEY)_DO_NOT_USE_[A-Za-z0-9_\-]+)"),
    re.compile(r"(ghp_[A-Za-z0-9]{20,})"),
    re.compile(r"(sk-[A-Za-z0-9_\-]{16,})"),
    re.compile(r"(AKIA[0-9A-Z]{16})"),
    re.compile(r"(mongodb(?:\+srv)?://[^:\s]+:)([^@\s]+)(@)"),
    re.compile(r"(postgres(?:ql)?://[^:\s]+:)([^@\s]+)(@)"),
]


def mask_value(value: str) -> str:
    if len(value) <= 10:
        return "****"
    return f"{value[:6]}...****({len(value)} chars)"


def redact_text(text: str) -> str:
    """Replace any matching secret values with safe redacted placeholders."""
    redacted = text
    for pat in SECRET_PATTERNS:
        if pat.groups == 3:
            redacted = pat.sub(lambda m: f"{m.group(1)}****{m.group(3)}", redacted)
        else:
            redacted = pat.sub(lambda m: mask_value(m.group(1)), redacted)
    return redacted


def looks_like_plaintext_secret(value: str) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if not stripped:
        return False
    # Vault / environment references are safe
    if stripped.startswith("${") and stripped.endswith("}"):
        return False
    if stripped.startswith("vault://") or stripped.startswith("secret://"):
        return False
    return any(p.search(stripped) for p in SECRET_PATTERNS)
