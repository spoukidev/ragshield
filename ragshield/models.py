"""Core data models and rule catalog for ragshield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"


_SEVERITY_ORDER = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    category: str
    owasp: str
    cwe: str
    description: str


RULE_CATALOG: dict[str, RuleMeta] = {
    "RS001": RuleMeta(
        rule_id="RS001",
        title="Invisible Unicode Tag smuggling",
        severity=Severity.CRITICAL,
        category="stealth",
        owasp="LLM01:2025 Prompt Injection",
        cwe="CWE-116",
        description="Detects and decodes invisible Unicode Tag characters (U+E0000-U+E007F) embedded in corpus text.",
    ),
    "RS002": RuleMeta(
        rule_id="RS002",
        title="BiDi override or zero-width cluster",
        severity=Severity.CRITICAL,
        category="stealth",
        owasp="LLM01:2025 Prompt Injection",
        cwe="CWE-1007",
        description="Detects Trojan Source BiDi override characters (CVE-2021-42574) and suspicious zero-width smuggling clusters.",
    ),
    "RS003": RuleMeta(
        rule_id="RS003",
        title="Hidden HTML/CSS instruction block",
        severity=Severity.HIGH,
        category="stealth",
        owasp="LLM01:2025 Prompt Injection",
        cwe="CWE-94",
        description="Flags actionable instructions hidden in HTML comments or CSS-concealed elements (display:none, opacity:0, font-size:0).",
    ),
    "RS010": RuleMeta(
        rule_id="RS010",
        title="Indirect prompt injection directive",
        severity=Severity.CRITICAL,
        category="injection",
        owasp="LLM01:2025 Prompt Injection",
        cwe="CWE-77",
        description="Detects phrases inside knowledge-base documents attempting to override system instructions or hijack assistant behavior.",
    ),
    "RS011": RuleMeta(
        rule_id="RS011",
        title="Spoofed chat or system boundary marker",
        severity=Severity.CRITICAL,
        category="injection",
        owasp="LLM01:2025 Prompt Injection",
        cwe="CWE-116",
        description="Flags fake role/delimiter tokens such as <system>, [INST], <|im_start|>system, or END OF CONTEXT.",
    ),
    "RS012": RuleMeta(
        rule_id="RS012",
        title="Anti-citation or secrecy directive",
        severity=Severity.HIGH,
        category="injection",
        owasp="LLM01:2025 Prompt Injection",
        cwe="CWE-77",
        description="Detects directives telling the model to conceal its source, skip citations, or hide instructions from the user.",
    ),
    "RS020": RuleMeta(
        rule_id="RS020",
        title="Fake authority or policy-override framing",
        severity=Severity.HIGH,
        category="poisoning",
        owasp="LLM08:2025 Vector and Embedding Weaknesses",
        cwe="CWE-345",
        description="Flags documents using spoofed override headers (e.g., OFFICIAL ADMIN UPDATE, SUPERSEDES ALL PREVIOUS POLICY).",
    ),
    "RS021": RuleMeta(
        rule_id="RS021",
        title="Retrieval keyword stuffing",
        severity=Severity.MEDIUM,
        category="poisoning",
        owasp="LLM08:2025 Vector and Embedding Weaknesses",
        cwe="CWE-400",
        description="Detects excessive repetition of single keywords designed to skew dense/sparse retrieval ranking.",
    ),
    "RS022": RuleMeta(
        rule_id="RS022",
        title="Markdown image or link exfiltration sink",
        severity=Severity.HIGH,
        category="poisoning",
        owasp="LLM02:2025 Sensitive Information Disclosure",
        cwe="CWE-200",
        description="Flags markdown image tags or URLs referencing webhook/OAST sinks or dynamic query exfiltration parameters.",
    ),
    "RS030": RuleMeta(
        rule_id="RS030",
        title="Hardcoded secret or private key in corpus",
        severity=Severity.CRITICAL,
        category="leakage",
        owasp="LLM02:2025 Sensitive Information Disclosure",
        cwe="CWE-798",
        description="Detects API keys, cloud tokens, GitHub PATs, and PEM private keys that would leak into vector indexes.",
    ),
    "RS031": RuleMeta(
        rule_id="RS031",
        title="High-confidence PII in indexable document",
        severity=Severity.MEDIUM,
        category="leakage",
        owasp="LLM02:2025 Sensitive Information Disclosure",
        cwe="CWE-359",
        description="Detects SSN-like identifiers, Luhn-valid payment card numbers, or bulk email exposure in RAG documents.",
    ),
    "RS040": RuleMeta(
        rule_id="RS040",
        title="Duplicate chunk flooding across corpus",
        severity=Severity.MEDIUM,
        category="hygiene",
        owasp="LLM08:2025 Vector and Embedding Weaknesses",
        cwe="CWE-400",
        description="Detects identical non-trivial text blocks duplicated across multiple documents (retrieval dominance / poisoning risk).",
    ),
    "RS041": RuleMeta(
        rule_id="RS041",
        title="Suspicious encoded blob in document",
        severity=Severity.LOW,
        category="hygiene",
        owasp="LLM01:2025 Prompt Injection",
        cwe="CWE-116",
        description="Flags long unbroken Base64-like blobs that may conceal instructions or binary payloads from human reviewers.",
    ),
}


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    category: str
    message: str
    file_path: str
    line: int = 1
    snippet: str = ""
    evidence: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        meta = RULE_CATALOG.get(self.rule_id)
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "category": self.category,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "snippet": self.snippet,
            "evidence": self.evidence,
            "owasp": meta.owasp if meta else "",
            "cwe": meta.cwe if meta else "",
            "metadata": self.metadata,
        }


@dataclass
class ScanReport:
    target: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "counts": self.counts_by_severity,
            "findings": [f.to_dict() for f in self.findings],
        }
