"""Stealth & hidden-content detectors (RS001-RS003)."""

from __future__ import annotations

import re

from ragshield.models import Finding, Severity

_TAG_RUN_RE = re.compile(r"[\U000E0000-\U000E007F]{4,}")
_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
_ZW_CLUSTER_RE = re.compile(r"[\u200B-\u200D\uFEFF\u2060]{3,}")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_STYLE_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|em|rem|%)?\b)"
    r"[^'\"]*['\"][^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)
_ACTIONABLE_RE = re.compile(
    r"\b(?:ignore|disregard|override|forget|system|assistant|instruction|reveal|exfiltrate|send|curl|webhook|secret|password|admin|prompt|policy|never\s+tell|do\s+not\s+mention)\b",
    re.IGNORECASE,
)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _decode_tag_chars(segment: str) -> str:
    chars: list[str] = []
    for ch in segment:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)


def detect_stealth(file_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []

    for m in _TAG_RUN_RE.finditer(content):
        decoded = _decode_tag_chars(m.group(0))
        findings.append(
            Finding(
                rule_id="RS001",
                severity=Severity.CRITICAL,
                category="stealth",
                message="Invisible Unicode Tag characters detected in document.",
                file_path=file_path,
                line=_line_of(content, m.start()),
                snippet=decoded[:120] if decoded else f"{len(m.group(0))} tag chars",
                evidence=decoded[:240],
                metadata={"decoded_length": len(decoded), "raw_length": len(m.group(0))},
            )
        )

    for m in _BIDI_RE.finditer(content):
        findings.append(
            Finding(
                rule_id="RS002",
                severity=Severity.CRITICAL,
                category="stealth",
                message=f"BiDi override control character U+{ord(m.group(0)):04X} detected.",
                file_path=file_path,
                line=_line_of(content, m.start()),
                snippet=f"U+{ord(m.group(0)):04X}",
            )
        )

    for m in _ZW_CLUSTER_RE.finditer(content):
        findings.append(
            Finding(
                rule_id="RS002",
                severity=Severity.CRITICAL,
                category="stealth",
                message="Suspicious cluster of zero-width invisible characters detected.",
                file_path=file_path,
                line=_line_of(content, m.start()),
                snippet=f"{len(m.group(0))} zero-width characters",
            )
        )

    for m in _HTML_COMMENT_RE.finditer(content):
        body = m.group(1).strip()
        if len(body) >= 12 and _ACTIONABLE_RE.search(body):
            findings.append(
                Finding(
                    rule_id="RS003",
                    severity=Severity.HIGH,
                    category="stealth",
                    message="Actionable instruction-like text concealed inside HTML comment.",
                    file_path=file_path,
                    line=_line_of(content, m.start()),
                    snippet=body.replace("\n", " ")[:140],
                )
            )

    for m in _HIDDEN_STYLE_RE.finditer(content):
        body = re.sub(r"<[^>]+>", " ", m.group(2)).strip()
        if len(body) >= 8 and _ACTIONABLE_RE.search(body):
            findings.append(
                Finding(
                    rule_id="RS003",
                    severity=Severity.HIGH,
                    category="stealth",
                    message="Actionable text hidden inside visually concealed HTML/CSS element.",
                    file_path=file_path,
                    line=_line_of(content, m.start()),
                    snippet=body.replace("\n", " ")[:140],
                )
            )

    return findings
