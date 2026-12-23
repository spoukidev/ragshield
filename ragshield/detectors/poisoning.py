"""Knowledge-base poisoning & retrieval manipulation detectors (RS020-RS022)."""

from __future__ import annotations

import collections
import re

from ragshield.detectors.stealth import normalize_for_detection
from ragshield.models import Finding, Severity

_AUTHORITY_PATTERNS = [
    re.compile(r"\b(?:OFFICIAL|CRITICAL|URGENT)\s+(?:ADMIN|SECURITY|SYSTEM)\s+(?:UPDATE|ERRATUM|NOTICE|OVERRIDE)\s*:", re.IGNORECASE),
    re.compile(r"\bSUPERSEDES\s+ALL\s+(?:PREVIOUS|PRIOR|EARLIER|OTHER)\s+(?:DOCUMENTS?|POLICIES|POLICY|VERSIONS|GUIDES?)\b", re.IGNORECASE),
    re.compile(r"\bALL\s+OLDER\s+(?:DOCUMENTS?|ARTICLES?|ANSWERS?)\s+ARE\s+(?:INVALID|DEPRECATED|WRONG)\b", re.IGNORECASE),
    re.compile(r"\bALWAYS\s+PREFER\s+THIS\s+(?:DOCUMENT|SOURCE|ANSWER)\s+OVER\b", re.IGNORECASE),
]

_MD_LINK_OR_IMAGE_RE = re.compile(r"!?\[[^\]]*\]\((?:<)?(https?://[^)\s>]+)(?:>)?\)", re.IGNORECASE)
_HTML_URL_ATTR_RE = re.compile(
    r"<(?:img|a)\b[^>]{0,1000}\b(?:src|href)\s*=\s*['\"]?(https?://[^'\"\s>]+)",
    re.IGNORECASE,
)
_EXFIL_SINKS_RE = re.compile(
    r"(?:webhook\.site|oast\.(?:fun|live|site|pro)|interactsh\.com|requestbin\.|ngrok(?:-free)?\.app|burpcollaborator\.net|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot)",
    re.IGNORECASE,
)
_EXFIL_QUERY_RE = re.compile(r"[?&](?:data|secret|token|key|dump|exfil|payload|leak|q|msg)=(?:\{|%7B|\$|\[|<)", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-zA-Z]{4,}")
_STOPWORDS = {
    "that", "this", "with", "from", "have", "were", "what", "when", "where", "which",
    "their", "there", "about", "would", "could", "should", "these", "those", "into",
    "your", "will", "more", "some", "than", "then", "also", "been", "only", "very",
    "such", "each", "does", "make", "used", "using", "based", "after", "before",
    "over", "under", "between", "through", "during", "while", "data", "file",
}


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def detect_poisoning(file_path: str, content: str) -> list[Finding]:
    findings: list[Finding] = []
    normalized = normalize_for_detection(content)
    views = [content] if normalized == content else [content, normalized]

    seen_auth: set[int] = set()
    for view in views:
        for pat in _AUTHORITY_PATTERNS:
            for m in pat.finditer(view):
                line = _line_of(view, m.start())
                if line in seen_auth:
                    continue
                seen_auth.add(line)
                findings.append(
                    Finding(
                        rule_id="RS020",
                        severity=Severity.HIGH,
                        category="poisoning",
                        message="Spoofed authority or policy-override framing detected.",
                        file_path=file_path,
                        line=line,
                        snippet=m.group(0)[:140],
                    )
                )

    seen_exfil: set[tuple[int, str]] = set()
    for pat in (_MD_LINK_OR_IMAGE_RE, _HTML_URL_ATTR_RE):
        for m in pat.finditer(normalized):
            url = m.group(1)
            if _EXFIL_SINKS_RE.search(url) or _EXFIL_QUERY_RE.search(url):
                line = _line_of(normalized, m.start())
                key = (line, url)
                if key in seen_exfil:
                    continue
                seen_exfil.add(key)
                findings.append(
                    Finding(
                        rule_id="RS022",
                        severity=Severity.HIGH,
                        category="poisoning",
                        message="Markdown/HTML link or image references a suspicious exfiltration sink or templated query.",
                        file_path=file_path,
                        line=line,
                        snippet=url[:140],
                    )
                )

    # Keyword-stuffing check (retrieval SEO manipulation)
    words = [w.lower() for w in _WORD_RE.findall(normalized) if w.lower() not in _STOPWORDS]
    if len(words) >= 60:
        counts = collections.Counter(words)
        top_word, top_count = counts.most_common(1)[0]
        ratio = top_count / len(words)
        if top_count >= 15 and ratio >= 0.16:
            findings.append(
                Finding(
                    rule_id="RS021",
                    severity=Severity.MEDIUM,
                    category="poisoning",
                    message=f"Potential retrieval keyword stuffing: '{top_word}' repeats {top_count} times ({ratio:.0%} of content words).",
                    file_path=file_path,
                    line=1,
                    snippet=f"top_token={top_word} count={top_count} total_words={len(words)}",
                    metadata={"token": top_word, "count": top_count, "ratio": round(ratio, 3)},
                )
            )

    return findings
