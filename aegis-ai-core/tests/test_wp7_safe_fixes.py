"""WP7 reproduction and regression tests: disable C/C++ auto-apply, block example-fix edits, enforce AST-verified fixes."""

from __future__ import annotations

import ast
from pathlib import Path
from types import SimpleNamespace

from lsprotocol import types as lsp

from src.lsp import server as lsp_server
from src.scanner.ai_analyzer import AIAnalyzer, build_local_fix_analysis


def test_wp7_cpp_assignment_to_comparison_rule_is_disabled() -> None:
    """Destructive case 1: C/C++ `=` -> `==` rewrite must be completely disabled."""
    source = "void check() {\n    if(currentPcb->flag=1)\n        return;\n}\n"
    finding = {
        "type": "ASSIGNMENT_IN_CONDITION",
        "severity": "Medium",
        "line": 2,
        "start_line": 2,
        "end_line": 2,
        "details": "C/C++: 条件表达式中出现赋值运算",
        "file": "sched.cpp",
        "language": "cpp",
    }

    local_result = build_local_fix_analysis(finding, source, "cpp")
    assert local_result is None or (
        local_result.fixed_code is None and getattr(local_result, "applicable", False) is False
    )

    analyzer = AIAnalyzer(enabled=False)
    ai_result = analyzer.analyze_finding(finding, language="cpp", source_code=source)
    assert ai_result.fixed_code is None
    assert getattr(ai_result, "applicable", False) is False


def test_wp7_cpp_all_auto_apply_fixes_are_disabled() -> None:
    """All C/C++ findings must be text-only; never return an applicable code replacement."""
    source = (
        "typedef struct PCB { char name[20]; } PCB, *pPCB;\n"
        "void createProcess(pPCB newPcb, char *name) {\n"
        "    strcpy(newPcb->name, name);\n"
        "}\n"
    )
    finding = {
        "type": "BUFFER_OVERFLOW",
        "severity": "Critical",
        "line": 3,
        "start_line": 3,
        "end_line": 3,
        "details": "C/C++: strcpy overflow",
        "file": "pcb.cpp",
        "language": "cpp",
    }

    local_result = build_local_fix_analysis(finding, source, "cpp")
    assert local_result is None or (
        local_result.fixed_code is None and getattr(local_result, "applicable", False) is False
    )

    analyzer = AIAnalyzer(enabled=True)
    result = analyzer.analyze_finding(finding, language="cpp", source_code=source)
    assert result.fixed_code is None
    assert result.error_code == "cpp_apply_disabled"
    assert getattr(result, "applicable", False) is False


def test_wp7_lsp_code_action_never_offers_example_fix_whole_line_replacement(tmp_path: Path) -> None:
    """Destructive case 2: example/template fixes must never offer a whole-line WorkspaceEdit."""
    target = tmp_path / "app.py"
    # Sibling valid statement on the same line as a vulnerable call
    source = 'keep_me = 1; cursor.execute("SELECT * FROM users WHERE id = " + user_id)\n'
    target.write_text(source, encoding="utf-8")
    uri = target.as_uri()

    server = lsp_server.create_server()
    fake_doc = SimpleNamespace(source=source, version=1)
    server.protocol._workspace = SimpleNamespace(get_text_document=lambda _u: fake_doc)
    handler = server.protocol.fm.features[lsp.TEXT_DOCUMENT_CODE_ACTION]

    diag = lsp.Diagnostic(
        range=lsp.Range(start=lsp.Position(line=0, character=13), end=lsp.Position(line=0, character=72)),
        message="SQL injection",
        severity=lsp.DiagnosticSeverity.Error,
        source="Aegis AI",
        code="SQL_INJECTION",
    )
    params = lsp.CodeActionParams(
        text_document=lsp.TextDocumentIdentifier(uri=uri),
        range=diag.range,
        context=lsp.CodeActionContext(diagnostics=[diag]),
    )
    actions = handler(params)

    example_edit_actions = [
        a for a in actions if isinstance(a, lsp.CodeAction) and a.edit is not None and "示例" in a.title
    ]
    assert example_edit_actions == [], (
        f"Example fix must not expose WorkspaceEdit: {[a.title for a in example_edit_actions]}"
    )


def test_wp7_validate_applicable_fix_enforces_all_four_invariants() -> None:
    """Applicable fixes must use AST node span, parse cleanly, remove original finding, and add 0 new findings."""
    from src.scanner.fix_validator import validate_applicable_fix

    source = "import os\ndef run(user_input):\n    safe_marker = 1; os.system(user_input)\n    return safe_marker\n"
    col_start = len("    safe_marker = 1; ")
    col_end = len("    safe_marker = 1; os.system(user_input)")
    finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 3,
        "start_line": 3,
        "start_character": col_start,
        "end_line": 3,
        "end_character": col_end,
        "file": "app.py",
        "language": "python",
    }

    # 1. Whole-line replacement (overwriting `safe_marker = 1;`) must be rejected.
    whole_line_res = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=finding,
        replacement_code="    subprocess.run(['echo', user_input], check=False)",
        start_line=3,
        start_character=0,
        end_line=3,
        end_character=len("    safe_marker = 1; os.system(user_input)"),
        is_example=False,
    )
    assert whole_line_res.applicable is False
    assert whole_line_res.rejection_reason

    # 2. Replacement introducing syntax error must be rejected.
    syntax_err_res = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=finding,
        replacement_code="subprocess.run(['echo', user_input",
        start_line=3,
        start_character=col_start,
        end_line=3,
        end_character=col_end,
        is_example=False,
    )
    assert syntax_err_res.applicable is False

    # 3. Replacement that does NOT remove original finding must be rejected.
    still_vuln_res = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=finding,
        replacement_code="os.system(str(user_input))",
        start_line=3,
        start_character=col_start,
        end_line=3,
        end_character=col_end,
        is_example=False,
    )
    assert still_vuln_res.applicable is False

    # 4. Replacement introducing a NEW finding must be rejected.
    new_vuln_res = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=finding,
        replacement_code="eval(user_input)",
        start_line=3,
        start_character=col_start,
        end_line=3,
        end_character=col_end,
        is_example=False,
    )
    assert new_vuln_res.applicable is False

    # 5. Clean AST-node-span replacement succeeds, preserves sibling statement, and parses cleanly.
    good_res = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=finding,
        replacement_code="print(user_input)",
        start_line=3,
        start_character=col_start,
        end_line=3,
        end_character=col_end,
        is_example=False,
    )
    assert good_res.applicable is True
    assert good_res.updated_source is not None
    assert "safe_marker = 1; print(user_input)" in good_res.updated_source
    ast.parse(good_res.updated_source)
