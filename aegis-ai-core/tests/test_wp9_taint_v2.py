"""WP9 reproduction tests: taint_engine=v2 Stage A (scopes & AST identifier matching)."""

from __future__ import annotations

from src.analysis.rule_engine import analyze_source
from src.analysis.taint import TaintAnalyzer


def test_wp9_stage_a_same_variable_name_isolated_across_scopes_python(monkeypatch) -> None:
    """Same variable name in two sibling Python functions must not leak taint in v2."""
    code = (
        "import os\n"
        "def bad_handler(request):\n"
        "    cmd = request.args.get('cmd')\n"
        "    return cmd\n\n"
        "def safe_handler():\n"
        "    cmd = 'echo ok'\n"
        "    os.system(cmd)\n"
    )

    analyzer_v2 = TaintAnalyzer(language="python", taint_engine="v2")
    v2_findings = analyzer_v2.analyze_code(code, "app.py")
    assert v2_findings == [], f"v2 must not leak taint across sibling scopes, got: {v2_findings}"

    # Verify via full rule_engine pipeline with AEGIS_TAINT_ENGINE=v2
    monkeypatch.setenv("AEGIS_TAINT_ENGINE", "v2")
    findings = analyze_source(code, "app.py", language="python")
    # Line 8 (`os.system(cmd)` where cmd='echo ok') must not be flagged as tainted user input
    tainted_line8 = [
        f
        for f in findings
        if f.get("line") == 8 and "用户输入" in str(f.get("details", ""))
    ]
    assert tainted_line8 == [], f"Safe sibling function flagged as user-input tainted: {tainted_line8}"


def test_wp9_stage_a_same_variable_name_isolated_across_scopes_js() -> None:
    """Same variable name in two sibling JS functions must not leak taint in v2."""
    code = (
        "function badHandler(req) {\n"
        "  const payload = req.query.code;\n"
        "  return payload;\n"
        "}\n"
        "function safeHandler() {\n"
        "  const payload = '1 + 1';\n"
        "  eval(payload);\n"
        "}\n"
    )
    analyzer_v2 = TaintAnalyzer(language="javascript", taint_engine="v2")
    v2_findings = analyzer_v2.analyze_code(code, "app.js")
    assert v2_findings == [], f"v2 must not leak taint across JS sibling scopes, got: {v2_findings}"


def test_wp9_stage_a_ast_identifier_exact_match_no_substring_propagation() -> None:
    """Tainting `id` must NOT propagate to `hidden`, `valid`, `provider`, or `obj.id` in v2."""
    py_code = (
        "import os\n"
        "def handler(request, obj):\n"
        "    id = request.args.get('id')\n"
        "    hidden = 'valid_command'\n"
        "    provider = obj.id\n"
        "    os.system(hidden)\n"
        "    os.system(provider)\n"
    )
    analyzer_py = TaintAnalyzer(language="python", taint_engine="v2")
    py_findings = analyzer_py.analyze_code(py_code, "sub.py")
    assert py_findings == [], f"v2 must not propagate taint via substring match, got: {py_findings}"

    js_code = (
        "function handler(req, cfg) {\n"
        "  const id = req.query.id;\n"
        "  const hidden = 'safe_identifier';\n"
        "  const valid = cfg.id;\n"
        "  eval(hidden);\n"
        "  eval(valid);\n"
        "}\n"
    )
    analyzer_js = TaintAnalyzer(language="javascript", taint_engine="v2")
    js_findings = analyzer_js.analyze_code(js_code, "sub.js")
    assert js_findings == [], f"v2 must not propagate taint via JS substring match, got: {js_findings}"


def test_wp9_stage_a_real_taint_in_same_scope_still_detected() -> None:
    """True positive within the same scope must still be detected in v2."""
    py_code = (
        "import os\n"
        "def handler(request):\n"
        "    cmd = request.args.get('cmd')\n"
        "    full_cmd = 'echo ' + cmd\n"
        "    os.system(full_cmd)\n"
    )
    analyzer_py = TaintAnalyzer(language="python", taint_engine="v2")
    py_findings = analyzer_py.analyze_code(py_code, "tp.py")
    assert len(py_findings) >= 1

    js_code = (
        "function handler(req) {\n"
        "  const code = req.query.code;\n"
        "  const wrapped = '(' + code + ')';\n"
        "  eval(wrapped);\n"
        "}\n"
    )
    analyzer_js = TaintAnalyzer(language="javascript", taint_engine="v2")
    js_findings = analyzer_js.analyze_code(js_code, "tp.js")
    assert len(js_findings) >= 1
