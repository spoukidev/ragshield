"""Scanner orchestration running all ragshield detectors."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from ragshield.detectors.hygiene import detect_duplicate_chunks, detect_hygiene_per_file
from ragshield.detectors.injection import detect_injection
from ragshield.detectors.leakage import detect_leakage
from ragshield.detectors.poisoning import detect_poisoning
from ragshield.detectors.stealth import detect_stealth
from ragshield.models import Finding, ScanReport

SUPPORTED_EXTENSIONS = {".md", ".markdown", ".txt", ".html", ".htm", ".json", ".jsonl", ".csv", ".rst"}
IGNORED_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache"}
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024


def discover_corpus_files(target: Path) -> list[Path]:
    if target.is_file():
        return [] if target.is_symlink() else [target]

    root_resolved = target.resolve()
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if path.is_symlink():
            continue
        try:
            rel_parts = path.relative_to(target).parts
        except ValueError:
            continue
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        try:
            if not path.resolve().is_relative_to(root_resolved):
                continue
        except OSError:
            continue
        files.append(path)
    return files


def _collect_json_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            _collect_json_strings(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_json_strings(item, out)


def _decoded_views(path: Path, content: str) -> list[str]:
    """Return additional decoded text views for JSON/JSONL/HTML/Markdown files."""
    suffix = path.suffix.lower()
    extras: list[str] = []

    if suffix == ".json":
        try:
            parsed = json.loads(content)
            strings: list[str] = []
            _collect_json_strings(parsed, strings)
            joined = "\n".join(strings)
            if joined and joined != content:
                extras.append(joined)
        except ValueError:
            pass
    elif suffix == ".jsonl":
        strings = []
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                _collect_json_strings(json.loads(line), strings)
            except ValueError:
                continue
        joined = "\n".join(strings)
        if joined and joined != content:
            extras.append(joined)
    elif suffix in {".html", ".htm", ".md", ".markdown"}:
        unescaped = html.unescape(content)
        if unescaped != content:
            extras.append(unescaped)

    return extras


def scan_path(target: Path, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> ScanReport:
    files = discover_corpus_files(target)
    base = target if target.is_dir() else target.parent
    findings: list[Finding] = []
    docs_for_dupes: dict[str, str] = {}

    for path in files:
        try:
            with path.open("rb") as fh:
                raw = fh.read(max_file_bytes)
            content = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        rel = str(path.relative_to(base)).replace("\\", "/")
        docs_for_dupes[rel] = content

        file_findings: list[Finding] = []
        views = [content, *_decoded_views(path, content)]
        seen_file_keys: set[tuple[str, int, str]] = set()
        for view_idx, view in enumerate(views):
            batch: list[Finding] = []
            batch.extend(detect_stealth(rel, view))
            batch.extend(detect_injection(rel, view))
            batch.extend(detect_poisoning(rel, view))
            batch.extend(detect_leakage(rel, view))
            if view_idx == 0:
                batch.extend(detect_hygiene_per_file(rel, view))
            for f in batch:
                key = (f.rule_id, f.line if view_idx == 0 else 0, f.message)
                if key not in seen_file_keys:
                    seen_file_keys.add(key)
                    file_findings.append(f)
        findings.extend(file_findings)

    findings.extend(detect_duplicate_chunks(docs_for_dupes))
    findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))

    return ScanReport(target=str(target), files_scanned=len(docs_for_dupes), findings=findings)
