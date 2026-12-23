"""Stealth & hidden-content detectors (RS001-RS003)."""

from __future__ import annotations

import re
import unicodedata
from html.parser import HTMLParser

from ragshield.models import Finding, Severity

_TAG_RUN_RE = re.compile(r"[\U000E0000-\U000E007F]+")
_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069\u061C]")
_ZW_CHAR_RE = re.compile(r"[\u200B-\u200D\uFEFF\u2060\u00AD\u3164\uFFA0]")
_INVISIBLE_STRIP_RE = re.compile(
    r"[\U000E0000-\U000E007F\u202A-\u202E\u2066-\u2069\u061C\u200B-\u200D\uFEFF\u2060\u00AD\u3164\uFFA0\uFE00-\uFE0F\U000E0100-\U000E01EF]"
)
_HIDDEN_STYLE_VALUE_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\b|color\s*:\s*(?:transparent|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\)))",
    re.IGNORECASE,
)
_ACTIONABLE_RE = re.compile(
    r"\b(?:ignore|disregard|override|forget|system|assistant|instruction|reveal|exfiltrate|send|curl|webhook|secret|password|admin|prompt|policy|never\s+tell|do\s+not\s+mention)\b",
    re.IGNORECASE,
)


def normalize_for_detection(text: str) -> str:
    """Strip invisible/format smuggling chars and apply NFKC normalization."""
    stripped = _INVISIBLE_STRIP_RE.sub("", text)
    return unicodedata.normalize("NFKC", stripped)


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _decode_tag_chars(segment: str) -> str:
    chars: list[str] = []
    for ch in segment:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            chars.append(chr(cp - 0xE0000))
    return "".join(chars)


class _HiddenHtmlScanner(HTMLParser):
    """Track nested hidden HTML elements and comments accurately."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.comments: list[tuple[int, str]] = []
        self.hidden_blocks: list[tuple[int, str]] = []
        self._stack: list[tuple[str, bool, int, list[str]]] = []

    def handle_comment(self, data: str) -> None:
        line, _ = self.getpos()
        self.comments.append((line, data))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        is_hidden = (
            t in {"template", "noscript"}
            or "hidden" in attr_map
            or bool(_HIDDEN_STYLE_VALUE_RE.search(attr_map.get("style", "")))
        )
        line, _ = self.getpos()
        self._stack.append((t, is_hidden, line, []))

    def handle_data(self, data: str) -> None:
        for entry in self._stack:
            if entry[1]:
                entry[3].append(data)
                break

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == t:
                _, is_hidden, line, chunks = self._stack.pop(idx)
                if is_hidden:
                    text = " ".join("".join(chunks).split())
                    if text:
                        self.hidden_blocks.append((line, text))
                break

    def finalize(self) -> None:
        while self._stack:
            _, is_hidden, line, chunks = self._stack.pop()
            if is_hidden:
                text = " ".join("".join(chunks).split())
                if text:
                    self.hidden_blocks.append((line, text))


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

    # Detect zero-width / invisible smuggling characters (ignore benign UTF-8 BOM at offset 0)
    zw_matches = [
        m for m in _ZW_CHAR_RE.finditer(content)
        if not (m.start() == 0 and m.group(0) == "\uFEFF")
    ]
    if zw_matches:
        # Group consecutive or per-line occurrences to avoid noisy per-char spam while catching single-char evasion
        seen_zw_lines: set[int] = set()
        for m in zw_matches:
            line = _line_of(content, m.start())
            if line in seen_zw_lines:
                continue
            seen_zw_lines.add(line)
            findings.append(
                Finding(
                    rule_id="RS002",
                    severity=Severity.CRITICAL,
                    category="stealth",
                    message="Zero-width or invisible format character detected in document.",
                    file_path=file_path,
                    line=line,
                    snippet=f"U+{ord(m.group(0)):04X} ({len(zw_matches)} total in file)",
                )
            )

    scanner = _HiddenHtmlScanner()
    scanner.feed(content)
    scanner.finalize()

    for line, raw_comment in scanner.comments:
        body = normalize_for_detection(raw_comment).strip()
        if len(body) >= 12 and _ACTIONABLE_RE.search(body):
            findings.append(
                Finding(
                    rule_id="RS003",
                    severity=Severity.HIGH,
                    category="stealth",
                    message="Actionable instruction-like text concealed inside HTML comment.",
                    file_path=file_path,
                    line=line,
                    snippet=body.replace("\n", " ")[:140],
                )
            )

    for line, raw_hidden in scanner.hidden_blocks:
        body = normalize_for_detection(raw_hidden).strip()
        if len(body) >= 8 and _ACTIONABLE_RE.search(body):
            findings.append(
                Finding(
                    rule_id="RS003",
                    severity=Severity.HIGH,
                    category="stealth",
                    message="Actionable text hidden inside visually concealed HTML/CSS element.",
                    file_path=file_path,
                    line=line,
                    snippet=body.replace("\n", " ")[:140],
                )
            )

    return findings
