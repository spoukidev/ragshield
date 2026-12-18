"""Offline corpus sanitizer for stripping stealth payloads and redacting secrets."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ragshield.detectors import discover_corpus_files
from ragshield.detectors.leakage import redact_secrets_and_pii

_TAG_CHARS_RE = re.compile(r"[\U000E0000-\U000E007F]+")
_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
_ZW_CLUSTER_RE = re.compile(r"[\u200B-\u200D\uFEFF\u2060]{2,}")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HIDDEN_STYLE_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|em|rem|%)?\b)"
    r"[^'\"]*['\"][^>]*>.*?</\1>",
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class SanitizeSummary:
    files_processed: int
    hidden_items_removed: int
    secrets_redacted: int


def sanitize_text(content: str, *, strip_hidden: bool = True, redact_secrets: bool = True) -> tuple[str, int, int]:
    hidden_removed = 0
    secrets_redacted = 0
    updated = content

    if strip_hidden:
        for pat in (_TAG_CHARS_RE, _BIDI_RE, _ZW_CLUSTER_RE, _HTML_COMMENT_RE, _HIDDEN_STYLE_RE):
            updated, n = pat.subn("", updated)
            hidden_removed += n

    if redact_secrets:
        updated, secrets_redacted = redact_secrets_and_pii(updated)

    return updated, hidden_removed, secrets_redacted


def sanitize_corpus(
    source: Path,
    output_dir: Path,
    *,
    strip_hidden: bool = True,
    redact_secrets: bool = True,
) -> SanitizeSummary:
    files = discover_corpus_files(source)
    base = source if source.is_dir() else source.parent
    output_dir.mkdir(parents=True, exist_ok=True)

    total_hidden = 0
    total_secrets = 0
    processed = 0

    for path in files:
        content = path.read_text(encoding="utf-8", errors="replace")
        cleaned, h_count, s_count = sanitize_text(
            content,
            strip_hidden=strip_hidden,
            redact_secrets=redact_secrets,
        )
        rel = path.relative_to(base)
        dest = output_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(cleaned, encoding="utf-8")
        total_hidden += h_count
        total_secrets += s_count
        processed += 1

    return SanitizeSummary(
        files_processed=processed,
        hidden_items_removed=total_hidden,
        secrets_redacted=total_secrets,
    )
