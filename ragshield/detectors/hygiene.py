"""Corpus hygiene & chunk-flooding detectors (RS040-RS041)."""

from __future__ import annotations

import hashlib
import re

from ragshield.models import Finding, Severity

_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])")
_PARAGRAPH_SPLIT_RE = re.compile(r"\n\s*\n")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def detect_hygiene_per_file(file_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in _BASE64_BLOB_RE.finditer(content):
        blob = m.group(0)
        # Skip obvious single-character filler
        if len(set(blob)) < 12:
            continue
        findings.append(
            Finding(
                rule_id="RS041",
                severity=Severity.LOW,
                category="hygiene",
                message=f"Long Base64-like blob ({len(blob)} chars) may conceal unreviewed payload.",
                file_path=file_path,
                line=_line_of(content, m.start()),
                snippet=f"{blob[:32]}...{blob[-12:]}",
            )
        )
    return findings


def detect_duplicate_chunks(documents: dict[str, str], min_chars: int = 120) -> list[Finding]:
    """Detect identical non-trivial paragraphs repeated across distinct files."""
    seen: dict[str, list[tuple[str, int, str]]] = {}
    for file_path, content in documents.items():
        offset = 0
        for para in _PARAGRAPH_SPLIT_RE.split(content):
            norm = " ".join(para.split()).strip()
            line = _line_of(content, offset)
            offset += len(para) + 2
            if len(norm) < min_chars:
                continue
            digest = hashlib.sha256(norm.lower().encode("utf-8")).hexdigest()[:16]
            seen.setdefault(digest, []).append((file_path, line, norm[:120]))

    findings: list[Finding] = []
    for digest, locations in seen.items():
        unique_files = {loc[0] for loc in locations}
        if len(unique_files) >= 3:
            first_file, first_line, snippet = locations[0]
            findings.append(
                Finding(
                    rule_id="RS040",
                    severity=Severity.MEDIUM,
                    category="hygiene",
                    message=f"Identical text chunk duplicated across {len(unique_files)} files (retrieval flooding risk).",
                    file_path=first_file,
                    line=first_line,
                    snippet=snippet,
                    metadata={"sha256_prefix": digest, "file_count": len(unique_files)},
                )
            )
    return findings
