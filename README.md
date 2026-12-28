# Aegis AI

<p align="center">
  <img src=".github/assets/aegis-product-hero.svg" alt="Aegis AI product overview" width="920">
</p>

<p align="center">
  <strong>Real-time security scanning for VS Code and Cursor, with AI-assisted fixes.</strong>
</p>

<p align="center">
  <a href="https://marketplace.visualstudio.com/items?itemName=wen-zai.aegis-ai-security">Install the VS Code extension</a>
  ·
  <a href="docs/VERIFICATION_GUIDE.md">Verify locally</a>
  ·
  <a href="docs/technical/DETECTION_QUALITY.md">Detection quality</a>
</p>

<p align="center">
  <a href="https://github.com/HWZ-499/aegis-ai/actions/workflows/security-scan.yml"><img alt="Security Scan" src="https://github.com/HWZ-499/aegis-ai/actions/workflows/security-scan.yml/badge.svg"></a>
  <img alt="Python 3.10-3.12" src="https://img.shields.io/badge/Python-3.10--3.12-2563eb">
  <img alt="Aegis Core 1.5.0" src="https://img.shields.io/badge/Core-1.5.0-7c3aed">
  <img alt="VS Code 0.6.7" src="https://img.shields.io/badge/VS%20Code-0.6.7-16a34a">
  <img alt="License MIT" src="https://img.shields.io/badge/License-MIT-111827">
</p>

## What It Does

Aegis AI catches common application security issues while you write code. It runs locally through an LSP backend, surfaces diagnostics inside the editor, and can generate framework-aware fix suggestions through DeepSeek, OpenAI, Ollama, or a custom compatible endpoint.

| Capability | Product behavior |
|---|---|
| Real-time IDE scanning | Diagnostics appear in VS Code / Cursor on save or command-triggered scans. |
| AST + taint analysis | Tree-sitter parsing and source-to-sink reasoning reduce regex-only noise. |
| AI-assisted remediation | Fix previews and remediation comments are available from editor actions. |
| Suppression workflow | `.aegis-baseline.json` and `aegis-ignore` keep accepted risk separate from fixed code. |
| CI-ready output | CLI supports JSON, HTML, Markdown, and SARIF report flows. |

## Coverage

| Language | Status |
|---|---|
| JavaScript / TypeScript | AST rules, taint-aware checks, IDE and CLI support |
| Python | AST rules, framework-aware sources and sinks, IDE and CLI support |
| PHP | Tree-sitter AST rules and taint-aware checks |
| Java / Go | Core multi-language rule support |
| C / C++ | Basic scan path support; automatic fix application is disabled (text remediation guidance only) |

Detected categories include SQL injection, NoSQL injection, XSS, command execution, path traversal, deserialization, SSRF, open redirect, hardcoded credentials, and buffer overflow patterns.

## Install

For normal use, install the extension from the Marketplace:

1. Open VS Code or Cursor.
2. Search for `Aegis AI Security Scanner`.
3. Install `wen-zai.aegis-ai-security`.
4. Open a supported file and run `Aegis: Scan Current File` or save the file.

The extension bundles the Python backend and creates its own managed runtime. Most users do not need to clone this repository.

## Optional AI Fixes

AI fixes are optional. Configure one provider when you want generated remediation suggestions:

```powershell
$env:AI_PROVIDER = "deepseek"
$env:DEEPSEEK_API_KEY = "your_key"

# or local Ollama
$env:AI_PROVIDER = "ollama"
$env:OLLAMA_BASE_URL = "http://localhost:11434/v1"
$env:OLLAMA_MODEL = "qwen2.5-coder"
```

Code action requests are explicit user actions. Opening a file or viewing a diagnostic does not automatically send code to an AI provider.

## Security Guarantees & Policies

### Unified CLI Exit Codes & Status Model

Every scan result carries an explicit `status` (`complete`, `partial`, `failed`, or `timeout`). Only `complete` scans update caches or count as clean; timeouts, parse failures, and Git failures never degrade silently to "0 findings" or "no changes".

| Exit code | Meaning |
|---:|---|
| `0` | Scan completed (`status=complete`) with no findings (or `--no-fail-on-findings` set on a complete scan) |
| `1` | Scan completed (`status=complete`) with one or more findings |
| `2` | Scan incomplete or failed (`partial` / `failed` / `timeout`), regardless of any partial findings |

### Untrusted Repository Policy

Files inside a scanned repository (`.env`, `.gitattributes`, repository-local Git config, and custom rule files) are treated as untrusted inputs and cannot redirect network endpoints or trigger command execution:

- Incremental change collection reads base blobs via `git ls-tree` + `git cat-file --batch` (without `--filters` or `--textconv`), reads working-tree files directly in Python without following symlinks, and invokes Git with `-c core.fsmonitor=false --no-optional-locks` so repository `.gitattributes` clean filters and fsmonitor hooks are never executed.
- Workspace `.env` files cannot override AI provider destinations (`AI_PROVIDER`, `AI_BASE_URL`, `*_API_KEY`, etc.).

### AI Data Egress Policy

- AI endpoints and credentials are loaded strictly from user-level configuration, VS Code user-level settings, or environment variables already present when Aegis starts. Workspace `.env` and workspace-level settings cannot override `provider`, `base_url`, or `api_key` (non-sensitive workspace options are allowlisted; workspace-level endpoints in VS Code require Workspace Trust plus explicit user confirmation displaying the full hostname).
- Local `ollama` never falls back to cloud providers by default. If local inference fails, AI review is marked `failed` while static findings are preserved with an explicit "AI review not executed" notice.
- Crossing the local → cloud fallback boundary requires explicitly opting in via `AI_ALLOW_CLOUD_FALLBACK=true` (`allow_cloud_fallback=True`); whenever fallback occurs, the actual provider used is recorded in logs and output.

### C/C++ Auto-Apply Disabled & Safe Fix Validation

- Automatic fix application is disabled for **C/C++** in both CLI and the VS Code extension; C/C++ remediation is displayed as text guidance only.
- Example/template fixes are marked non-applicable (display-only) and never expose whole-line replacement edits.
- Retained applicable fixes must pass all four validation invariants before application: exact AST node span match (no whole-line overwrite), zero syntax errors on re-parse, verified elimination of the selected finding under the active rule configuration, and zero newly introduced findings.

## CLI

Use the Python core directly for local scans or CI:

```powershell
cd aegis-ai-core
pip install -e .

python -m src.scanner.cli <target-project> --format json
python -m src.scanner.cli <target-project> --format html --output report.html
python -m src.scanner.cli <target-project> --format sarif --output results.sarif
```

## Quality Signals

Latest reproducible real-project baseline:

| Target | Snapshot | Language | Recall | Precision | F1 |
|---|---|---:|---:|---:|---:|
| DVWA | 2026-07-12 | PHP | 100.0% | 44.2% | 0.61 |
| NodeGoat | 2026-07-12 | JavaScript | 100.0% | 85.7% | 0.92 |

These clean-worktree reports record scanner/target revisions, dirty state, ground-truth SHA-256, runtime environment, scan duration, peak RSS, and auditable TP/FP/FN/TN details. Historical reports under `aegis-ai-core/scripts/reports/` are not comparable unless rerun with the same provenance contract. See [Detection Quality](docs/technical/DETECTION_QUALITY.md) for the evaluation workflow and regression process, and [WP9 Taint v2 Evaluation](docs/technical/WP9_TAINT_V2_EVALUATION.md) for the Stage A experimental taint-engine comparison.

## Repository

| Path | Purpose |
|---|---|
| `aegis-ai-core/` | Python scanner, rule engine, LSP server, CLI, tests, benchmark scripts |
| `aegis-vscode/` | VS Code / Cursor extension |
| `docs/` | Verification and detection-quality documentation |
| `.github/workflows/` | Release and benchmark automation |

## Development

```powershell
cd aegis-ai-core
python -m pytest tests/
ruff check src tests
ruff format --check src tests
python scripts/typecheck_gate.py --group ci

cd ..\aegis-vscode
npm run check
```

Rule behavior changes should include focused true-positive or false-positive fixtures under `aegis-ai-core/tests/rules/`.

## Community

- [Contributing guide](CONTRIBUTING.md)
- [YAML DSL rule authoring](docs/technical/DSL_RULE_AUTHORING.md)
- [Community rule template](aegis-ai-core/templates/rules/community-rule.yaml)
- [Security policy](SECURITY.md)

## License

MIT
