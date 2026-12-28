# Aegis AI

Aegis is a VS Code extension and command-line tool for security code review. It runs static checks locally and highlights potential issues in the editor. You can use the scanner without a language model or connect one for optional fix suggestions.

[VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=wen-zai.aegis-ai-security) · [Extension guide](aegis-vscode/README.md) · [Python core](aegis-ai-core/README.md) · [Local verification](docs/VERIFICATION_GUIDE.md)

## Quick start in VS Code

1. Install Python 3.10–3.12 and the [Aegis extension](https://marketplace.visualstudio.com/items?itemName=wen-zai.aegis-ai-security).
2. Open a source file in a trusted project. In the Command Palette, run `Aegis: Scan Current File`.
3. In the **Problems** panel, select a warning to jump to the relevant line. Review the code in context before making changes.

The extension bundles the Python backend. Initial setup may download dependencies. You can also run `Aegis: Scan Workspace` or enable `aegisAI.scanOnSave`.

This repository contains extension version **0.6.7** and core version **1.5.0**. The Marketplace build may differ from the source on `main`.

## Run the CLI from source

From the repository root, use a Python virtual environment (`>=3.10,<3.13`). These commands install the core, run a regular scan on its source directory, then compare the working tree of this repository with `HEAD`.

```powershell
cd aegis-ai-core
python -m pip install -e .
python -m src.scanner.cli src --format json
aegis changes --repo .. --base HEAD
```

The regular scan also supports HTML, Markdown and SARIF reports.

### Comparing Python changes

`aegis changes` compares the working tree with a Git revision. It groups findings into new, existing and no longer detected. The comparison covers a subset of Python checks. If a warning disappears, verify the fix in the code and tests.

Check the JSON `status` before interpreting the counts. A `partial` or `failed` comparison exits with code 2. Exit code 0 can include new findings, no changes or files outside the supported scope.

[Comparison logic](aegis-ai-core/src/scanner/changes_scanner.py) · [Test cases](aegis-ai-core/tests/test_changes_scanner.py)

## Coverage and limitations

| Language | Available checks |
| --- | --- |
| Python, JavaScript, TypeScript, PHP | Syntax tree rules and selected data-flow checks. Coverage varies by language and framework. |
| Java, Go | A smaller set of language-specific rules. |
| C, C++ | Limited checks. Automatic application of fixes is disabled. |

Static checks can miss issues and flag harmless code. Reviewers still need to check requirements, callers and tests. A baseline (`.aegis-baseline.json`) or an `aegis-ignore` comment suppresses a finding. Suppression is not a fix.

### Optional AI suggestions

The extension can request suggestions from DeepSeek (`deepseek`), OpenAI (`openai`), Ollama (`ollama`) or a compatible endpoint (`custom`). A request may send source code and context to the configured provider. Check the destination, fallback settings and your project's data policy before enabling this feature. Review and test suggested edits.

See the [extension guide](aegis-vscode/README.md) for provider settings, including `DEEPSEEK_API_KEY`, `OPENAI_API_KEY` and `OLLAMA_BASE_URL`.

### Evaluation

The [detection quality notes](docs/technical/DETECTION_QUALITY.md) describe the evaluation datasets and methodology. Results on specific DVWA and NodeGoat revisions apply to those examples and their labels. They do not establish accuracy on a different codebase. The [experimental data-flow comparison](docs/technical/WP9_TAINT_V2_EVALUATION.md) documents a separate experiment.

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
python -m pip install -e ".[dev]"
python -m pytest tests/
ruff check src tests
ruff format --check src tests
python scripts/typecheck_gate.py --group ci

cd ..\aegis-vscode
npm ci
npm run check
```

Rule behavior changes should include focused true-positive or false-positive fixtures under `aegis-ai-core/tests/rules/`.

## Community

- [Contributing guide](CONTRIBUTING.md)
- [YAML DSL rule authoring](docs/technical/DSL_RULE_AUTHORING.md)
- [Community rule template](aegis-ai-core/templates/rules/community-rule.yaml)
- [Security policy](SECURITY.md)

## License

[MIT](LICENSE)
