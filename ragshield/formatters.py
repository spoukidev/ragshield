"""Output formatters: text, JSON, Markdown, and SARIF 2.1.0."""

from __future__ import annotations

import json

from ragshield import __version__
from ragshield.models import RULE_CATALOG, ScanReport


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
        msg = f.message.replace("|", "\\|")
        lines.append(f"| `{f.severity.value.upper()}` | `{f.rule_id}` | `{f.file_path}:{f.line}` | {msg} |")
    return "\n".join(lines)


def format_sarif(report: ScanReport) -> str:
    rules = []
    for meta in RULE_CATALOG.values():
        rules.append(
            {
                "id": meta.rule_id,
                "name": meta.title,
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "defaultConfiguration": {"level": meta.severity.sarif_level},
                "properties": {
                    "tags": ["security", "rag", meta.category],
                    "owasp": meta.owasp,
                    "cwe": meta.cwe,
                },
            }
        )

    results = []
    for f in report.findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line)},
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
