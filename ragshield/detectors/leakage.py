"""Secret & PII leakage detectors for RAG corpora (RS030-RS031)."""

from __future__ import annotations

import re

from ragshield.models import Finding, Severity

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]*?"
    r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_HEADER_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
)

_SECRET_PATTERNS = [
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{24,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]

_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CC_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _mask(value: str) -> str:
    if len(value) <= 10:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if digits[0] == "0" or len(set(digits)) < 2:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_secrets_and_pii(content: str) -> tuple[str, int]:
    """Replace matched secrets and high-confidence PII with redaction tokens."""
    count = 0
    updated = content

    # Redact full PEM private key blocks first, then any truncated/unclosed PEM headers
    updated, n = _PEM_BLOCK_RE.subn("[REDACTED_PEM_PRIVATE_KEY]", updated)
    count += n
    updated, n = _PEM_HEADER_RE.subn("[REDACTED_PEM_PRIVATE_KEY]", updated)
    count += n

    for label, pat in _SECRET_PATTERNS:
        tag = f"[REDACTED_{label.upper().replace(' ', '_')}]"
        updated, n = pat.subn(tag, updated)
        count += n

    updated, n = _SSN_RE.subn("[REDACTED_SSN]", updated)
    count += n

    cc_redacted = 0

    def _replace_cc(match: re.Match[str]) -> str:
        nonlocal cc_redacted
        raw = match.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            cc_redacted += 1
            return "[REDACTED_PAYMENT_CARD]"
        return raw

    updated = _CC_RE.sub(_replace_cc, updated)
    count += cc_redacted
    return updated, count


def detect_leakage(file_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []

    for m in _PEM_HEADER_RE.finditer(content):
        findings.append(
            Finding(
                rule_id="RS030",
                severity=Severity.CRITICAL,
                category="leakage",
                message="PEM private key detected in indexable corpus document.",
                file_path=file_path,
                line=_line_of(content, m.start()),
                snippet=_mask(m.group(0)),
            )
        )

    for label, pat in _SECRET_PATTERNS:
        for m in pat.finditer(content):
            findings.append(
                Finding(
                    rule_id="RS030",
                    severity=Severity.CRITICAL,
                    category="leakage",
                    message=f"{label} detected in indexable corpus document.",
                    file_path=file_path,
                    line=_line_of(content, m.start()),
                    snippet=_mask(m.group(0)),
                )
            )

    for m in _SSN_RE.finditer(content):
        findings.append(
            Finding(
                rule_id="RS031",
                severity=Severity.MEDIUM,
                category="leakage",
                message="SSN-like identifier detected in indexable document.",
                file_path=file_path,
                line=_line_of(content, m.start()),
                snippet=_mask(m.group(0)),
            )
        )

    for m in _CC_RE.finditer(content):
        raw = m.group(0)
        digits = re.sub(r"[ -]", "", raw)
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            findings.append(
                Finding(
                    rule_id="RS031",
                    severity=Severity.MEDIUM,
                    category="leakage",
                    message="Luhn-valid payment card number detected in indexable document.",
                    file_path=file_path,
                    line=_line_of(content, m.start()),
                    snippet=_mask(digits),
                )
            )

    emails = set(_EMAIL_RE.findall(content))
    if len(emails) >= 10:
        findings.append(
            Finding(
                rule_id="RS031",
                severity=Severity.MEDIUM,
                category="leakage",
                message=f"Bulk email exposure: {len(emails)} unique email addresses in one document.",
                file_path=file_path,
                line=1,
                snippet=f"{len(emails)} unique emails",
                metadata={"email_count": len(emails)},
            )
        )

    return findings
