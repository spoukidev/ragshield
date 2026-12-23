"""Output formatters: text, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json
import re
from urllib.parse import quote

from ragshield import __version__
from ragshield.models import RULE_CATALOG, ScanReport, Severity

_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "7.8",
    Severity.MEDIUM: "5.3",
    Severity.LOW: "3.1",
}


def _pascal_id(title: str) -> str:
    parts = re.findall(r"[A-Za-z0-9]+", title)
    return "".join(p[:1].upper() + p[1:] for p in parts) or "Rule"


def _escape_md_cell(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`").replace("\r", " ").replace("\n", " ")


def format_text(report: ScanReport) -> str:
    lines: list[str] = [
        f"ragshield v{__version__} — scanned {report.files_scanned} file(s) in {report.target}",
    ]
    if not report.findings:
        lines.append("No issues found.")
        return "\n".join(lines)

    counts = report.counts_by_severity
    lines.append(
        "Findings: "
        f"{len(report.findings)} total "
        f"(critical={counts['critical']}, high={counts['high']}, medium={counts['medium']}, low={counts['low']})"
    )
    lines.append("")
    for f in report.findings:
        lines.append(f"[{f.severity.value.upper():8s}] {f.rule_id} {f.file_path}:{f.line}")
        lines.append(f"           {f.message}")
        if f.snippet:
            lines.append(f"           > {f.snippet}")
    return "\n".join(lines)


def format_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def format_markdown(report: ScanReport) -> str:
    counts = report.counts_by_severity
    lines = [
        "# ragshield Security Report",
        "",
        f"- **Target:** `{report.target}`",
        f"- **Files scanned:** {report.files_scanned}",
        f"- **Findings:** {len(report.findings)} "
        f"(critical: {counts['critical']}, high: {counts['high']}, medium: {counts['medium']}, low: {counts['low']})",
        "",
    ]
    if not report.findings:
        lines.append("No issues detected.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Location | Message |")
    lines.append("| --- | --- | --- | --- |")
    for f in report.findings:
        loc = _escape_md_cell(f"{f.file_path}:{f.line}")
        msg = _escape_md_cell(f.message)
        lines.append(f"| `{f.severity.value.upper()}` | `{f.rule_id}` | `{loc}` | {msg} |")
    return "\n".join(lines)


def format_sarif(report: ScanReport) -> str:
    rules = []
    for meta in RULE_CATALOG.values():
        rules.append(
            {
                "id": meta.rule_id,
                "name": _pascal_id(meta.title),
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "defaultConfiguration": {"level": meta.severity.sarif_level},
                "properties": {
                    "tags": ["security", "rag", meta.category],
                    "owasp": meta.owasp,
                    "cwe": meta.cwe,
                    "security-severity": _SECURITY_SEVERITY[meta.severity],
                },
            }
        )

    results = []
    for f in report.findings:
        region: dict[str, object] = {"startLine": max(1, f.line)}
        if f.snippet:
            region["snippet"] = {"text": f.snippet}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(f.file_path, safe="/")},
                            "region": region,
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ragshield",
                        "version": __version__,
                        "informationUri": "https://github.com/spoukidev/ragshield",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
