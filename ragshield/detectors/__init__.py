"""Scanner orchestration running all ragshield detectors."""

from __future__ import annotations

from pathlib import Path

from ragshield.detectors.hygiene import detect_duplicate_chunks, detect_hygiene_per_file
from ragshield.detectors.injection import detect_injection
from ragshield.detectors.leakage import detect_leakage
from ragshield.detectors.poisoning import detect_poisoning
from ragshield.detectors.stealth import detect_stealth
from ragshield.models import Finding, ScanReport

SUPPORTED_EXTENSIONS = {".md", ".markdown", ".txt", ".html", ".htm", ".json", ".jsonl", ".csv", ".rst"}
IGNORED_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache"}


def discover_corpus_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS:
            files.append(path)
    return files


def scan_path(target: Path) -> ScanReport:
    files = discover_corpus_files(target)
    base = target if target.is_dir() else target.parent
    findings: list[Finding] = []
    docs_for_dupes: dict[str, str] = {}

    for path in files:
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(base)).replace("\\", "/")
        docs_for_dupes[rel] = content
        findings.extend(detect_stealth(rel, content))
        findings.extend(detect_injection(rel, content))
        findings.extend(detect_poisoning(rel, content))
        findings.extend(detect_leakage(rel, content))
        findings.extend(detect_hygiene_per_file(rel, content))

    findings.extend(detect_duplicate_chunks(docs_for_dupes))
    findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))

    return ScanReport(target=str(target), files_scanned=len(docs_for_dupes), findings=findings)
