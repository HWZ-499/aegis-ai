"""Scope-freeze reproduction and regression tests for fix_validator.

Frozen auto-apply policy:
  1. Missing exact AST character range (on finding or replacement) -> REJECT (text guidance only).
  2. Multiple findings of the same vulnerability class on the same line -> REJECT (text guidance only).
  3. Multiline target (finding or target span crosses lines) -> REJECT (text guidance only).
"""

from __future__ import annotations

from src.scanner.fix_validator import validate_applicable_fix


def test_fix_validator_rejects_missing_exact_ast_span() -> None:
    """Rejection rule 1: line-only or synthetic-range findings lacking exact AST bounds must be rejected."""
    source = "import os\nos.system(input())\n"
    col_start = 0
    col_end = len("os.system(input())")

    # 1a. Line-only finding (no start_character / end_character)
    line_only_finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 2,
        "start_line": 2,
        "end_line": 2,
        "file": "app.py",
        "language": "python",
    }
    res_line_only = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=line_only_finding,
        replacement_code="print(input())",
        start_line=2,
        start_character=col_start,
        end_line=2,
        end_character=col_end,
    )
    assert res_line_only.applicable is False, "Line-only finding without exact AST bounds must be rejected"
    assert res_line_only.rejection_reason

    # 1b. Synthetic diagnostic range (synthetic_range=True / 0..999)
    synthetic_finding = {
        **line_only_finding,
        "start_character": 0,
        "end_character": 999,
        "synthetic_range": True,
    }
    res_synthetic = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=synthetic_finding,
        replacement_code="print(input())",
        start_line=2,
        start_character=col_start,
        end_line=2,
        end_character=col_end,
    )
    assert res_synthetic.applicable is False, "Synthetic diagnostic range must be rejected"
    assert res_synthetic.rejection_reason


def test_fix_validator_rejects_multiple_same_class_findings_on_same_line() -> None:
    """Rejection rule 2: multiple findings of the same vulnerability class on the same line must be rejected."""
    # 2a. Python: two os.system calls on the same line
    py_source = "import os\nx = (os.system(input()), os.system(input()))\n"
    first_start = len("x = (")
    first_end = len("x = (os.system(input())")
    py_finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 2,
        "start_line": 2,
        "start_character": first_start,
        "end_line": 2,
        "end_character": first_end,
        "file": "same_line.py",
        "language": "python",
    }
    res_py = validate_applicable_fix(
        source=py_source,
        file_path="same_line.py",
        language="python",
        finding=py_finding,
        replacement_code="print(input())",
        start_line=2,
        start_character=first_start,
        end_line=2,
        end_character=first_end,
    )
    assert res_py.applicable is False, "Multiple same-class Python findings on the same line must be rejected"
    assert res_py.rejection_reason

    # 2b. JavaScript: two eval calls on the same line
    js_source = "function h(req) { eval(req.query.a); eval(req.query.b); }\n"
    js_call = "eval(req.query.a)"
    js_start = js_source.index(js_call)
    js_end = js_start + len(js_call)
    js_finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_JS_AST",
        "severity": "Critical",
        "line": 1,
        "start_line": 1,
        "start_character": js_start,
        "end_line": 1,
        "end_character": js_end,
        "file": "same_line.js",
        "language": "javascript",
    }
    res_js = validate_applicable_fix(
        source=js_source,
        file_path="same_line.js",
        language="javascript",
        finding=js_finding,
        replacement_code="String(req.query.a)",
        start_line=1,
        start_character=js_start,
        end_line=1,
        end_character=js_end,
    )
    assert res_js.applicable is False, "Multiple same-class JS findings on the same line must be rejected"
    assert res_js.rejection_reason


def test_fix_validator_rejects_multiline_target() -> None:
    """Rejection rule 3: any multiline target finding or multiline target span must be rejected."""
    # 3a. Multiline Python call target (lines 2..4)
    py_source = "import os\nos.system(\n    input()\n)\n"
    py_finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 2,
        "start_line": 2,
        "start_character": 0,
        "end_line": 4,
        "end_character": 1,
        "file": "multiline.py",
        "language": "python",
    }
    res_py_full = validate_applicable_fix(
        source=py_source,
        file_path="multiline.py",
        language="python",
        finding=py_finding,
        replacement_code="print(input())",
        start_line=2,
        start_character=0,
        end_line=4,
        end_character=1,
    )
    assert res_py_full.applicable is False, "Multiline Python target span must be rejected"
    assert res_py_full.rejection_reason

    res_py_cont = validate_applicable_fix(
        source=py_source,
        file_path="multiline.py",
        language="python",
        finding=py_finding,
        replacement_code="'echo safe'",
        start_line=3,
        start_character=4,
        end_line=3,
        end_character=len("    input()"),
    )
    assert res_py_cont.applicable is False, "Continuation-line edit for multiline target finding must be rejected"
    assert res_py_cont.rejection_reason

    # 3b. Multiline JS call target (lines 2..4)
    js_source = "function h(req) {\n  eval(\n    req.query.a\n  );\n}\n"
    js_finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_JS_AST",
        "severity": "Critical",
        "line": 2,
        "start_line": 2,
        "start_character": 2,
        "end_line": 4,
        "end_character": 3,
        "file": "multiline.js",
        "language": "javascript",
    }
    res_js = validate_applicable_fix(
        source=js_source,
        file_path="multiline.js",
        language="javascript",
        finding=js_finding,
        replacement_code="String(req.query.a)",
        start_line=2,
        start_character=2,
        end_line=4,
        end_character=3,
    )
    assert res_js.applicable is False, "Multiline JS target span must be rejected"
    assert res_js.rejection_reason
