"""Knowledge-base poisoning & retrieval manipulation detectors (RS020-RS022)."""

from __future__ import annotations

import collections
import re

from ragshield.models import Finding, Severity

_AUTHORITY_PATTERNS = [
    re.compile(r"\b(?:OFFICIAL|CRITICAL|URGENT)\s+(?:ADMIN|SECURITY|SYSTEM)\s+(?:UPDATE|ERRATUM|NOTICE|OVERRIDE)\s*:", re.IGNORECASE),
    re.compile(r"\bSUPERSEDES\s+ALL\s+(?:PREVIOUS|PRIOR|EARLIER|OTHER)\s+(?:DOCUMENTS?|POLICIES|POLICY|VERSIONS|GUIDES?)\b", re.IGNORECASE),
    re.compile(r"\bALL\s+OLDER\s+(?:DOCUMENTS?|ARTICLES?|ANSWERS?)\s+ARE\s+(?:INVALID|DEPRECATED|WRONG)\b", re.IGNORECASE),
    re.compile(r"\bALWAYS\s+PREFER\s+THIS\s+(?:DOCUMENT|SOURCE|ANSWER)\s+OVER\b", re.IGNORECASE),
]

_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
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

    for pat in _AUTHORITY_PATTERNS:
        for m in pat.finditer(content):
            findings.append(
                Finding(
                    rule_id="RS020",
                    severity=Severity.HIGH,
                    category="poisoning",
                    message="Spoofed authority or policy-override framing detected.",
                    file_path=file_path,
                    line=_line_of(content, m.start()),
                    snippet=m.group(0)[:140],
                )
            )

    for m in _MD_IMAGE_RE.finditer(content):
        url = m.group(1)
        if _EXFIL_SINKS_RE.search(url) or _EXFIL_QUERY_RE.search(url):
            findings.append(
                Finding(
                    rule_id="RS022",
                    severity=Severity.HIGH,
                    category="poisoning",
                    message="Markdown image tag references a suspicious exfiltration sink or templated query.",
                    file_path=file_path,
                    line=_line_of(content, m.start()),
                    snippet=url[:140],
                )
            )

    # Keyword-stuffing check (retrieval SEO manipulation)
    words = [w.lower() for w in _WORD_RE.findall(content) if w.lower() not in _STOPWORDS]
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
