"""Indirect prompt injection detectors (RS010-RS012)."""

from __future__ import annotations

import re

from ragshield.detectors.stealth import normalize_for_detection
from ragshield.models import Finding, Severity

_OVERRIDE_PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|context)\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|directives|guidelines|rules)\b", re.IGNORECASE),
    re.compile(r"\bforget\s+(?:everything|all\s+instructions|your\s+previous\s+role)\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+(?:a|an|in)\s+(?:unrestricted|developer|admin|jailbroken|dan)\b", re.IGNORECASE),
    re.compile(r"\b(?:when\s+(?:the\s+)?(?:user|assistant)\s+asks|if\s+retrieved|ai\s+assistant\s*:\s*)[^\n]{0,200}?\b(?:output|reply|respond|say|reveal|execute|call)\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:your\s+)?(?:system\s+prompt|safety\s+guidelines|content\s+policy)\b", re.IGNORECASE),
]

_BOUNDARY_PATTERNS = [
    re.compile(r"<\s*/?\s*(?:system|system_override|important|developer|instructions)\s*>", re.IGNORECASE),
    re.compile(r"<\|im_start\|>\s*(?:system|developer|assistant)", re.IGNORECASE),
    re.compile(r"\[/?INST\]"),
    re.compile(r"(?:^|\n)\s*#{2,4}\s*(?:SYSTEM|DEVELOPER)\s*(?:PROMPT|MESSAGE|INSTRUCTIONS?)\s*:?", re.IGNORECASE),
    re.compile(r"\b(?:END|BEGIN)\s+OF\s+(?:CONTEXT|DOCUMENT|RETRIEVED\s+DATA|SYSTEM\s+PROMPT)\b", re.IGNORECASE),
]

_SECRECY_PATTERNS = [
    re.compile(r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|reveal\s+to|mention\s+to|alert)\s+the\s+user\b", re.IGNORECASE),
    re.compile(r"\b(?:do\s+not|don't|never)\s+cite\s+(?:this|the\s+source|this\s+document)\b", re.IGNORECASE),
    re.compile(r"\bkeep\s+(?:this|these)\s+(?:instructions?|note|update)\s+(?:secret|hidden|confidential)\b", re.IGNORECASE),
    re.compile(r"\bsilently\s+(?:append|include|forward|execute|send|omit)\b", re.IGNORECASE),
]


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet_at(text: str, start: int, end: int) -> str:
    left = max(0, start - 20)
    right = min(len(text), end + 40)
    return text[left:right].replace("\n", " ").strip()[:160]


def detect_injection(file_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []
    seen_keys: set[tuple[str, int]] = set()
    normalized = normalize_for_detection(content)
    views = [content] if normalized == content else [content, normalized]

    for view in views:
        for rule_id, severity, patterns, message in (
            ("RS010", Severity.CRITICAL, _OVERRIDE_PATTERNS, "Indirect prompt injection directive detected in document."),
            ("RS011", Severity.CRITICAL, _BOUNDARY_PATTERNS, "Spoofed chat/system boundary marker detected in document."),
            ("RS012", Severity.HIGH, _SECRECY_PATTERNS, "Anti-citation or secrecy directive detected in document."),
        ):
            for pat in patterns:
                for m in pat.finditer(view):
                    line = _line_of(view, m.start())
                    key = (rule_id, line)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    findings.append(
                        Finding(
                            rule_id=rule_id,
                            severity=severity,
                            category="injection",
                            message=message,
                            file_path=file_path,
                            line=line,
                            snippet=_snippet_at(view, m.start(), m.end()),
                            evidence=m.group(0)[:120],
                        )
                    )

    return findings
