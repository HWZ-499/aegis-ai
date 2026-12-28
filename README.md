# Aegis AI

Aegis is a static analysis tool for code review. The VS Code extension flags code for inspection. A separate command-line tool compares findings before and after a Python code change. Both checks can run locally without a language model.

Aegis 是一个辅助代码评审的开源项目。VS Code 插件在编辑器里标出值得复查的代码。对于 Python 项目，命令行工具还能对比改动前后的检查结果，帮助评审人区分新增告警和已有告警。基础检查无需接入大模型。

[VS Code Marketplace](https://marketplace.visualstudio.com/items?itemName=wen-zai.aegis-ai-security) · [Extension guide](aegis-vscode/README.md) · [Python core](aegis-ai-core/README.md) · [Local verification](docs/VERIFICATION_GUIDE.md)

## What changed in this review?

Suppose you add five lines of comments above a statement that triggered a warning. The warning moves from line 20 to line 25. Counting every unfamiliar line number as a new finding would give the reviewer the same work twice.

The Python `aegis changes` command compares findings against a Git revision. It uses the rule and code context to match occurrences one at a time, so a line number change alone need not create a new finding.

| Result | What to check |
| --- | --- |
| `new` | The current finding has no match in the base revision. Inspect the change and its context. |
| `existing` | A matching finding was present before. Check whether the surrounding logic changed its impact. |
| `no_longer_detected` | The previous finding has no current match. Verify the change before marking the issue as fixed. |

Matching can miss a heavily rewritten statement. This comparison currently covers a subset of Python checks. It runs separately from the editor scan. See the [comparison code](aegis-ai-core/src/scanner/changes_scanner.py) and [test cases](aegis-ai-core/tests/test_changes_scanner.py).

## Try it in VS Code

1. Install Python 3.10–3.12 and the [Aegis extension](https://marketplace.visualstudio.com/items?itemName=wen-zai.aegis-ai-security).
2. Open a file in a project you trust. Run `Aegis: Scan Current File` from the Command Palette.
3. Open a diagnostic in the Problems panel. Read the flagged statement and its surrounding code before deciding whether to change it.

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

The regular scan also supports HTML, Markdown and SARIF reports. For `aegis changes`, read the JSON `status` before interpreting the counts. `no_changes` and `out_of_scope` describe the input. A `partial` or `failed` comparison exits with code 2. A completed comparison can return 0 even when it reports new findings.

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
