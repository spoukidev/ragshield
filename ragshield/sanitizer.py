"""Offline corpus sanitizer for stripping stealth payloads and redacting secrets."""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

from ragshield.detectors import DEFAULT_MAX_FILE_BYTES, discover_corpus_files
from ragshield.detectors.leakage import redact_secrets_and_pii
from ragshield.detectors.stealth import _HIDDEN_STYLE_VALUE_RE

_TAG_CHARS_RE = re.compile(r"[\U000E0000-\U000E007F]+")
_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069\u061C]")
_ZW_RE = re.compile(r"[\u200B-\u200D\u2060\u00AD\u3164\uFFA0\uFE00-\uFE0F\U000E0100-\U000E01EF]+")
_MID_BOM_RE = re.compile(r"(?<!\A)\uFEFF+")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")


class _HiddenElementStripper(HTMLParser):
    """Strip visually hidden HTML elements cleanly, even when nested."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.out: list[str] = []
        self.removed_count = 0
        self._hidden_depth = 0
        self._stack: list[tuple[str, bool]] = []

    def _is_hidden(self, tag: str, attrs: list[tuple[str, str | None]]) -> bool:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        return (
            t in {"template", "noscript"}
            or "hidden" in attr_map
            or bool(_HIDDEN_STYLE_VALUE_RE.search(attr_map.get("style", "")))
        )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        hidden = self._is_hidden(tag, attrs)
        self._stack.append((tag.lower(), hidden))
        if hidden:
            if self._hidden_depth == 0:
                self.removed_count += 1
            self._hidden_depth += 1
        elif self._hidden_depth == 0:
            raw = self.get_starttag_text()
            if raw:
                self.out.append(raw)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._is_hidden(tag, attrs):
            if self._hidden_depth == 0:
                self.removed_count += 1
        elif self._hidden_depth == 0:
            raw = self.get_starttag_text()
            if raw:
                self.out.append(raw)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        matched_hidden = False
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == t:
                _, was_hidden = self._stack.pop(idx)
                matched_hidden = was_hidden
                break
        if matched_hidden:
            self._hidden_depth = max(0, self._hidden_depth - 1)
        elif self._hidden_depth == 0:
            self.out.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._hidden_depth == 0:
            self.out.append(data)

    def handle_entityref(self, name: str) -> None:
        if self._hidden_depth == 0:
            self.out.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        if self._hidden_depth == 0:
            self.out.append(f"&#{name};")

    def handle_comment(self, data: str) -> None:
        if self._hidden_depth == 0:
            self.out.append(f"<!--{data}-->")

    def handle_decl(self, decl: str) -> None:
        if self._hidden_depth == 0:
            self.out.append(f"<!{decl}>")


def _strip_hidden_html_elements(text: str) -> tuple[str, int]:
    if "<" not in text:
        return text, 0
    stripper = _HiddenElementStripper()
    stripper.feed(text)
    stripper.close()
    if stripper.removed_count == 0:
        return text, 0
    return "".join(stripper.out), stripper.removed_count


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
        for pat in (_TAG_CHARS_RE, _BIDI_RE, _ZW_RE, _MID_BOM_RE):
            updated, n = pat.subn("", updated)
            hidden_removed += n

        # Fixed-point loop defeats nested comment/tag reconstruction (e.g. <!<!--x-->-- payload -->)
        for _ in range(5):
            pass_removed = 0
            updated, n = _HTML_COMMENT_RE.subn("", updated)
            pass_removed += n
            updated, n = _strip_hidden_html_elements(updated)
            pass_removed += n
            hidden_removed += pass_removed
            if pass_removed == 0:
                break

    if redact_secrets:
        updated, secrets_redacted = redact_secrets_and_pii(updated)

    return updated, hidden_removed, secrets_redacted


def sanitize_corpus(
    source: Path,
    output_dir: Path,
    *,
    strip_hidden: bool = True,
    redact_secrets: bool = True,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> SanitizeSummary:
    src_resolved = source.resolve()
    out_resolved = output_dir.resolve()
    if out_resolved == src_resolved or (source.is_dir() and out_resolved.is_relative_to(src_resolved)):
        raise ValueError("output_dir must not be the same as or inside source directory.")

    files = discover_corpus_files(source)
    base = source if source.is_dir() else source.parent
    output_dir.mkdir(parents=True, exist_ok=True)

    total_hidden = 0
    total_secrets = 0
    processed = 0

    for path in files:
        with path.open("rb") as fh:
            raw = fh.read(max_file_bytes)
        content = raw.decode("utf-8", errors="replace")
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
