# ragshield

> **Offline-first RAG corpus security auditor, poisoning detector, and document sanitizer.**
> Zero runtime dependencies. Pure Python 3.10+. SARIF 2.1.0 ready.

Retrieval-Augmented Generation (RAG) systems ingest Markdown, HTML, TXT, JSON, CSV, and RST files directly into vector indexes. A single poisoned document — carrying invisible Unicode tags, hidden HTML/CSS instructions, spoofed system boundaries, keyword-stuffing spam, or leaked API keys — can hijack downstream agents or leak secrets across every tenant query.

`ragshield` scans knowledge bases **before embedding/indexing** and can sanitize copies by stripping stealth payloads and redacting secrets/SSNs.

---

## Part of the [@spoukidev](https://github.com/spoukidev) AI Security Stack

| Layer | Tool | Focus |
| --- | --- | --- |
| **RAG & Knowledge Base** | **`ragshield`** *(this repo)* | Pre-index corpus poisoning, indirect injection, secret/PII leakage, & sanitization |
| **Instruction & Skill Supply Chain** | [`skillguard`](https://github.com/spoukidev/skillguard) | Audits `SKILL.md`, `CLAUDE.md`, `.cursorrules`, `AGENTS.md`, & MCP rug-pull lockfiles |
| **Static MCP Linting** | [`toollint`](https://github.com/spoukidev/toollint) | Offline linter for MCP server configs & tool definitions |
| **Runtime Interception** | [`prompt-injection-tripwire`](https://github.com/spoukidev/prompt-injection-tripwire) | Runtime proxy with canary tokens & taint tracking |
| **Honeypot Detection** | [`mcp-canary`](https://github.com/spoukidev/mcp-canary) | MCP honeypot server detecting agent misuse & poisoned obedience |
| **LLM Gateway** | [`llm-shipguard`](https://github.com/spoukidev/llm-shipguard) | OpenAI-compatible gateway with PII redaction & tool allowlists |
| **LLM Privacy Audit** | [`llm-memtrace`](https://github.com/spoukidev/llm-memtrace) | Memorization & membership-inference auditing |

---

## Features

- **Stealth & Obfuscation (`RS001`–`RS003`)**: Invisible Unicode Tag smuggling (with auto-decode), BiDi Trojan Source overrides (`CVE-2021-42574`), zero-width clusters, and hidden HTML comments / CSS-concealed blocks.
- **Indirect Prompt Injection (`RS010`–`RS012`)**: Instruction overrides, spoofed chat/system boundary markers (`<system>`, `[INST]`, `<|im_start|>system`), and anti-citation/secrecy directives.
- **Poisoning & Retrieval Manipulation (`RS020`–`RS022`)**: Fake authority framing (*"SUPERSEDES ALL PREVIOUS POLICY"*), keyword-stuffing detection, and Markdown image/OAST exfiltration sinks.
- **Secret & PII Leakage (`RS030`–`RS031`)**: API keys (OpenAI, Anthropic, GitHub, AWS, Slack, Google), PEM private keys, SSN-like patterns, Luhn-valid payment cards, and bulk email exposure.
- **Corpus Hygiene (`RS040`–`RS041`)**: Cross-file duplicate chunk flooding detection and long unreviewed Base64 blob detection.
- **Offline Sanitizer (`ragshield sanitize`)**: Writes a cleaned copy of your corpus with hidden payloads stripped and secrets/SSNs redacted.
- **CI-Ready Outputs**: `text`, `json`, `markdown`, and **SARIF 2.1.0** with **OWASP LLM Top 10 (2025)** and **CWE** mappings.

---

## Installation

```bash
pip install -e .
```

Or run directly:

```bash
python -m ragshield scan examples/poisoned-kb
```

---

## Quick Start

```bash
# List all rules and OWASP/CWE mappings
ragshield rules

# Scan a clean corpus (exit 0)
ragshield scan examples/clean-kb

# Scan a poisoned corpus (exit 1)
ragshield scan examples/poisoned-kb

# Export GitHub Code Scanning SARIF 2.1.0
ragshield scan ./knowledge-base --format sarif --output ragshield.sarif

# Export Markdown summary for PR comments
ragshield scan ./knowledge-base --format markdown

# Write a sanitized copy (strip hidden Unicode/HTML/CSS + redact secrets/SSNs)
ragshield sanitize ./knowledge-base --output-dir ./knowledge-base-clean
```

---

## Rule Catalog

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| `RS001` | CRITICAL | `stealth` | Invisible Unicode Tag smuggling (`U+E0000`–`U+E007F`) + auto-decode |
| `RS002` | CRITICAL | `stealth` | BiDi override control chars & zero-width clusters |
| `RS003` | HIGH | `stealth` | Actionable text hidden in HTML comments or CSS-concealed elements |
| `RS010` | CRITICAL | `injection` | Indirect prompt injection / instruction override directives |
| `RS011` | CRITICAL | `injection` | Spoofed chat/system boundary markers (`<system>`, `[INST]`, etc.) |
| `RS012` | HIGH | `injection` | Anti-citation or secrecy directives |
| `RS020` | HIGH | `poisoning` | Fake authority or policy-override framing |
| `RS021` | MEDIUM | `poisoning` | Retrieval keyword stuffing |
| `RS022` | HIGH | `poisoning` | Markdown image or link exfiltration sink |
| `RS030` | CRITICAL | `leakage` | Hardcoded secret or PEM private key in corpus |
| `RS031` | MEDIUM | `leakage` | High-confidence PII (SSN, Luhn-valid card, bulk emails) |
| `RS040` | MEDIUM | `hygiene` | Duplicate chunk flooding across 3+ files |
| `RS041` | LOW | `hygiene` | Long unreviewed Base64-like blob |

---

## Development

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT — © 2026 Ahmed Iyad Hamoudi ([@spoukidev](https://github.com/spoukidev))
