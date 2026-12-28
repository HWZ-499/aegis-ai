"""WP-R reproduction and regression tests addressing Codex review findings on PR #15, #16, #17."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from src.analysis.base.analysis_context import tree_sitter_node_to_range
from src.analysis.rule_engine import analyze_source
from src.analysis.tree_sitter_runtime import get_thread_parser
from src.lsp import server as lsp_server
from src.scanner.ai_analyzer import AIAnalyzer
from src.scanner.fix_validator import validate_applicable_fix
from src.scanner.incremental_scanner import IncrementalScanner


def _run_git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def test_wpr_incremental_changed_lines_form_feed_keeps_new_eval(tmp_path: Path) -> None:
    """PR #15 Codex: \\f before an edited line must not shift changed_lines and drop a new eval finding."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _run_git(repo, "init")
    _run_git(repo, "config", "user.name", "Aegis Test")
    _run_git(repo, "config", "user.email", "test@aegis.local")
    _run_git(repo, "config", "core.autocrlf", "false")

    target = repo / "app.py"
    target.write_bytes(b"# header\x0ccontinued\nsafe = 1\n")
    _run_git(repo, "add", "app.py")
    _run_git(repo, "commit", "-m", "initial")

    # Edit line 2 to introduce eval(input()) while keeping literal \f in line 1 comment
    target.write_bytes(b"# header\x0ccontinued\neval(input())\n")

    scanner = IncrementalScanner(str(repo), base_ref="HEAD")
    changed_lines = scanner.get_changed_lines(target)
    assert changed_lines == {2}, f"Expected changed_lines={{2}}, got {changed_lines}"

    results = scanner.scan_incremental()
    app_findings = results.get("app.py", [])
    assert any(f.get("line") == 2 for f in app_findings), (
        f"Newly introduced eval(input()) on line 2 was dropped due to \\f line split mismatch: {results}"
    )


def test_wpr_multibyte_column_conversion_preserves_tree_sitter_line_boundaries() -> None:
    """PR #17 Codex: literal U+000B / U+000C in JS source must not truncate columns via str.splitlines()."""
    for ctrl_char in ("\u000b", "\u000c"):
        js_code = f'const msg = "a{ctrl_char} b"; eval(req.query.code);'
        expected_start = len(f'const msg = "a{ctrl_char} b"; '.encode("utf-16-le")) // 2
        expected_end = len(f'const msg = "a{ctrl_char} b"; eval(req.query.code)'.encode("utf-16-le")) // 2
        assert expected_start == 20
        assert expected_end == 40

        findings = analyze_source(js_code, "ctrl.js", language="javascript")
        eval_findings = [f for f in findings if f.get("line") == 1]
        assert eval_findings, f"Expected finding on line 1, got: {findings}"
        finding = eval_findings[0]
        assert finding.get("start_character") == expected_start, (
            f"Expected start_character={expected_start}, got {finding.get('start_character')}"
        )
        assert finding.get("end_character") == expected_end, (
            f"Expected end_character={expected_end}, got {finding.get('end_character')}"
        )

        # Also check explicit-source branch of tree_sitter_node_to_range directly
        parser = get_thread_parser("javascript")
        assert parser is not None
        tree = parser.parse(js_code.encode("utf-8"))
        call_node = None
        stack = [tree.root_node]
        while stack:
            n = stack.pop()
            if n.type == "call_expression":
                call_node = n
                break
            stack.extend(reversed(n.children))
        assert call_node is not None
        explicit_range = tree_sitter_node_to_range(call_node, source=js_code)
        assert explicit_range["start_character"] == expected_start
        assert explicit_range["end_character"] == expected_end


def test_wpr_fix_validator_uses_custom_rules_and_rejects_unreproduced_target(tmp_path: Path) -> None:
    """PR #16 Codex (3a): re-scan must use configured custom rules and reject when target cannot be reproduced."""
    rules_dir = tmp_path / ".aegis" / "rules"
    rules_dir.mkdir(parents=True)
    (rules_dir / "custom_danger.yaml").write_text(
        "\n".join(
            [
                "id: custom.python.dangerous-sink",
                "vuln_type: CUSTOM_DANGER",
                "severity: HIGH",
                "language: python",
                "message: Custom dangerous sink detected",
                "patterns:",
                "  - pattern: dangerous_custom_sink($ARG)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    source = "def run(x):\n    dangerous_custom_sink(x)\n"
    finding = {
        "type": "CUSTOM_DANGER",
        "rule_id": "custom.python.dangerous-sink",
        "severity": "High",
        "line": 2,
        "start_line": 2,
        "end_line": 2,
        "file": str(tmp_path / "app.py"),
        "language": "python",
    }
    col_start = 4
    col_end = len("    dangerous_custom_sink(x)")

    # 1. Without custom rule dirs, target cannot be reproduced -> MUST reject (never silently pass).
    unreproduced = validate_applicable_fix(
        source=source,
        file_path=str(tmp_path / "app.py"),
        language="python",
        finding=finding,
        replacement_code="dangerous_custom_sink(str(x))",
        start_line=2,
        start_character=col_start,
        end_line=2,
        end_character=col_end,
    )
    assert unreproduced.applicable is False

    # 2. With custom rule dirs configured, unchanged custom-rule violation MUST still be rejected.
    still_bad = validate_applicable_fix(
        source=source,
        file_path=str(tmp_path / "app.py"),
        language="python",
        finding=finding,
        replacement_code="dangerous_custom_sink(str(x))",
        start_line=2,
        start_character=col_start,
        end_line=2,
        end_character=col_end,
        extra_rule_dirs=[rules_dir],
        rules_allowed_root=tmp_path,
    )
    assert still_bad.applicable is False

    # 3. With custom rule dirs configured, clean replacement eliminating custom finding MUST succeed.
    fixed = validate_applicable_fix(
        source=source,
        file_path=str(tmp_path / "app.py"),
        language="python",
        finding=finding,
        replacement_code="safe_custom_sink(x)",
        start_line=2,
        start_character=col_start,
        end_line=2,
        end_character=col_end,
        extra_rule_dirs=[rules_dir],
        rules_allowed_root=tmp_path,
    )
    assert fixed.applicable is True


def test_wpr_fix_validator_matches_selected_finding_location_with_line_shift() -> None:
    """PR #16 Codex (3b): verify the selected finding disappeared by location (with line delta), not file-wide count."""
    source = "import os\ndef run(a, b):\n    os.system(a)\n    os.system(b)\n    return 1\n"
    selected_finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 4,
        "start_line": 4,
        "end_line": 4,
        "file": "app.py",
        "language": "python",
    }

    # Case 1: Function-node replacement removes line 3's os.system(a) while KEEPING selected os.system(b).
    # File-wide RCE count drops 2 -> 1, so naive count check falsely accepts, but location check MUST reject.
    func_end_col = len("    return 1")
    cheating_fix = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=selected_finding,
        replacement_code="def run(a, b):\n    print(a)\n    os.system(b)\n    return 1",
        start_line=2,
        start_character=0,
        end_line=5,
        end_character=func_end_col,
    )
    assert cheating_fix.applicable is False

    # Case 2: Valid multiline replacement on line 3 (shifts line 4's pre-existing finding to line 5)
    # when line 3 is selected -> MUST succeed because shifted pre-existing finding is accounted for.
    line3_finding = {
        **selected_finding,
        "line": 3,
        "start_line": 3,
        "end_line": 3,
    }
    valid_multiline = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=line3_finding,
        replacement_code="print(\n        a,\n    )",
        start_line=3,
        start_character=4,
        end_line=3,
        end_character=len("    os.system(a)"),
    )
    assert valid_multiline.applicable is True

    # Case 3: Editing line 3 fixes os.system(a) but introduces a brand-new os.system(a) inside the same replacement.
    concealed_new = validate_applicable_fix(
        source=source,
        file_path="app.py",
        language="python",
        finding=selected_finding,
        replacement_code="print(b); os.system(b)",
        start_line=4,
        start_character=4,
        end_line=4,
        end_character=len("    os.system(b)"),
    )
    assert concealed_new.applicable is False


def test_wpr_ai_prompt_and_parser_carry_exact_ast_character_ranges(tmp_path: Path) -> None:
    """PR #16 Codex (3c): AI prompt, response parser, and LSP generateFix must carry exact AST character spans."""
    source = "import os\ndef run(user_input):\n    safe = 1; os.system(user_input)\n    return safe\n"
    col_start = len("    safe = 1; ")
    col_end = len("    safe = 1; os.system(user_input)")

    finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 3,
        "start_line": 3,
        "start_character": col_start,
        "end_line": 3,
        "end_character": col_end,
        "file": str(tmp_path / "app.py"),
        "language": "python",
        "details": "Command execution risk",
    }

    analyzer = AIAnalyzer(enabled=False)
    prompt = analyzer._build_analysis_prompt(finding, language="python")
    assert "fix_start_character" in prompt
    assert "fix_end_character" in prompt
    assert "保留原缩进" not in prompt

    raw_response = json.dumps(
        {
            "is_false_positive": False,
            "confidence": 0.92,
            "risk_level": "Critical",
            "explanation": "Use safe print instead of os.system.",
            "fix_start_line": 3,
            "fix_start_character": col_start,
            "fix_end_line": 3,
            "fix_end_character": col_end,
            "fixed_code": "print(user_input)",
            "fix_description": "Replace os.system call node with safe print call.",
        }
    )
    parsed = analyzer._parse_ai_response(raw_response, finding)
    assert parsed.fix_start_line == 3
    assert parsed.fix_start_character == col_start
    assert parsed.fix_end_line == 3
    assert parsed.fix_end_character == col_end
    assert parsed.fixed_code == "print(user_input)"

    # End-to-end LSP on_generate_fix passes exact AST character span from provider response
    target = tmp_path / "app.py"
    target.write_text(source, encoding="utf-8")
    uri = target.as_uri()
    server = lsp_server.create_server()
    fake_doc = SimpleNamespace(source=source, version=1)
    server.protocol._workspace = SimpleNamespace(get_text_document=lambda _u: fake_doc)

    class _FakeAI:
        enabled = True

        def analyze_finding(
            self, f: dict[str, Any], language: str | None = None, source_code: str | None = None
        ) -> Any:
            assert f.get("start_character") == col_start
            assert f.get("end_character") == col_end
            return parsed

    server._ai_analyzer = _FakeAI()  # type: ignore[attr-defined]
    handler = server.protocol.fm.features["aegis/generateFix"]
    response = handler(
        {
            "uri": uri,
            "rule_id": "RCE_COMMAND_EXEC",
            "start_line": 3,
            "start_character": col_start,
            "end_line": 3,
            "end_character": col_end,
            "message": "Command execution risk",
        }
    )
    assert response is not None
    assert response.get("applicable") is True
    assert response.get("start_character") == col_start
    assert response.get("end_character") == col_end
    assert response.get("fixed_code") == "print(user_input)"


def test_wpr_pr9_git_changes_preserves_sparse_checkout_exclusions(tmp_path: Path) -> None:
    """PR #9 Codex: sparse-checkout skip-worktree files absent on disk must NOT be reported as deleted."""
    from src.scanner.git_changes import collect_git_changes

    repo = tmp_path / "sparse_repo"
    repo.mkdir()
    _run_git(repo, "init")
    _run_git(repo, "config", "user.name", "Aegis Test")
    _run_git(repo, "config", "user.email", "test@aegis.local")
    _run_git(repo, "config", "core.autocrlf", "false")

    (repo / "keep").mkdir()
    (repo / "omit").mkdir()
    (repo / "keep" / "app.py").write_bytes(b"x = 1\n")
    (repo / "omit" / "secret.py").write_bytes(b"y = 2\n")
    _run_git(repo, "add", ".")
    _run_git(repo, "commit", "-m", "initial")

    # Configure sparse checkout keeping only `keep/` so `omit/secret.py` is unmaterialized with skip-worktree bit.
    _run_git(repo, "sparse-checkout", "init", "--cone")
    _run_git(repo, "sparse-checkout", "set", "keep")
    assert not (repo / "omit" / "secret.py").exists()

    snapshot = collect_git_changes(repo, base="HEAD")
    assert snapshot.entries == (), f"Clean sparse-checkout must report 0 changes, got: {snapshot.entries}"


def test_wpr_pr9_git_changes_bounds_memory_for_large_unchanged_blobs(tmp_path: Path, monkeypatch) -> None:
    """PR #9 Codex: unchanged large blobs must not all be materialized simultaneously in one batch dict."""
    from src.scanner import git_changes

    repo = tmp_path / "large_repo"
    repo.mkdir()
    _run_git(repo, "init")
    _run_git(repo, "config", "user.name", "Aegis Test")
    _run_git(repo, "config", "user.email", "test@aegis.local")
    _run_git(repo, "config", "core.autocrlf", "false")

    # Create a 3 MiB unchanged asset and a small modified Python file
    (repo / "asset.bin").write_bytes(b"A" * (3 * 1024 * 1024))
    (repo / "app.py").write_bytes(b"x = 1\n")
    _run_git(repo, "add", ".")
    _run_git(repo, "commit", "-m", "initial")

    (repo / "app.py").write_bytes(b"x = 2\n")

    batch_calls: list[int] = []
    orig_batch = git_changes._read_base_blobs_batch

    def _spy_batch(repo_root: Path, oids: list[str]) -> dict[str, bytes]:
        result = orig_batch(repo_root, oids)
        batch_calls.append(sum(len(v) for v in result.values()))
        return result

    monkeypatch.setattr(git_changes, "_read_base_blobs_batch", _spy_batch)
    snapshot = git_changes.collect_git_changes(repo, base="HEAD")
    assert [e.path for e in snapshot.entries] == ["app.py"]
    assert all(total_bytes <= 2 * 1024 * 1024 for total_bytes in batch_calls), (
        f"Batch read materialized >2 MiB at once: {batch_calls}"
    )


def test_wpr_pr12_ai_summary_reports_skipped_when_no_reviews_executed() -> None:
    """PR #12 Codex: when all findings are skipped (e.g. Low severity), summary must NOT claim 'complete'."""
    analyzer = AIAnalyzer(enabled=True, api_key="ollama", api_base="http://localhost:11434/v1")
    low_finding = {
        "type": "INFO_LEAK",
        "severity": "Low",
        "line": 1,
        "file": "app.py",
        "details": "Low severity note",
    }
    batch_results = analyzer.analyze_findings_batch([low_finding])
    summary = analyzer.get_analysis_summary(batch_results)
    assert summary["status"] == "skipped", f"Expected status='skipped', got {summary}"
    assert summary["completed_count"] == 0
    assert summary["skipped_count"] == 1
    assert "未执行" in summary["note"] or "跳过" in summary["note"]


def test_wpr_fix_validator_preserves_crlf_newline_widths_for_python_edits() -> None:
    """PR #18 Codex: CRLF newlines before an edited Python AST node must preserve exact 2-char widths."""
    source = "import os\r\nos.system(input())\r\n"
    finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 2,
        "start_line": 2,
        "end_line": 2,
        "file": "crlf_app.py",
        "language": "python",
    }
    res = validate_applicable_fix(
        source=source,
        file_path="crlf_app.py",
        language="python",
        finding=finding,
        replacement_code="print(input())",
        start_line=2,
        start_character=0,
        end_line=2,
        end_character=len("os.system(input())"),
    )
    assert res.applicable is True, f"Valid CRLF fix rejected: {res.rejection_reason}"
    assert res.updated_source == "import os\r\nprint(input())\r\n"


def test_wpr_fix_validator_preserves_columns_beyond_998_on_long_line() -> None:
    """PR #18 Codex: genuine AST columns >= 999 on long/minified lines must not be discarded as sentinels."""
    call1 = "eval(req.query.a)"
    padding = " const pad = '" + ("x" * 1020) + "'; "
    call2 = "eval(req.query.b)"
    source = f"function h(req) {{ {call1};{padding}{call2}; }}\n"
    col_start = source.index(call1)
    col_end = col_start + len(call1)
    assert source.index(call2) > 999

    finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_JS_AST",
        "severity": "Critical",
        "line": 1,
        "start_line": 1,
        "start_character": col_start,
        "end_line": 1,
        "end_character": col_end,
        "file": "minified.js",
        "language": "javascript",
    }
    res = validate_applicable_fix(
        source=source,
        file_path="minified.js",
        language="javascript",
        finding=finding,
        replacement_code="String(req.query.a)",
        start_line=1,
        start_character=col_start,
        end_line=1,
        end_character=col_end,
    )
    assert res.applicable is True, f"Valid fix on long line rejected: {res.rejection_reason}"
    assert res.updated_source is not None
    assert "String(req.query.a);" in res.updated_source
    assert call2 in res.updated_source


def test_wpr_fix_validator_rejects_newly_dangerous_same_line_alias_sink() -> None:
    """PR #18 Codex: replacing eval with require('child_process') making cp.exec newly dangerous MUST be rejected."""
    source = "function h(req) { const cp = eval(req.query.a); cp.exec(req.query.b); }\n"
    target_call = "eval(req.query.a)"
    col_start = source.index(target_call)
    col_end = col_start + len(target_call)

    finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_JS_AST",
        "severity": "Critical",
        "line": 1,
        "start_line": 1,
        "start_character": col_start,
        "end_line": 1,
        "end_character": col_end,
        "file": "alias.js",
        "language": "javascript",
    }
    res = validate_applicable_fix(
        source=source,
        file_path="alias.js",
        language="javascript",
        finding=finding,
        replacement_code="require('child_process')",
        start_line=1,
        start_character=col_start,
        end_line=1,
        end_character=col_end,
    )
    assert res.applicable is False, "Replacement turning untouched same-line cp.exec into RCE must be rejected"


def test_wpr_fix_validator_handles_multiline_python_sink_with_incomplete_span() -> None:
    """PR #18 Codex: incomplete single-line Python finding spans must resolve their enclosing AST span."""
    source = "import os\nos.system(\n    input()\n)\n"
    findings = analyze_source(source, "multiline_rce.py", language="python")
    rce_findings = [f for f in findings if str(f.get("type") or "").upper() == "RCE_COMMAND_EXEC"]
    assert rce_findings, f"Expected RCE finding on multiline os.system call, got: {findings}"
    finding = rce_findings[0]
    assert finding.get("line") == 2

    # 1. Valid AST-node fix on continuation line 3 (`input()` -> `'echo safe'`) must be accepted.
    valid = validate_applicable_fix(
        source=source,
        file_path="multiline_rce.py",
        language="python",
        finding=finding,
        replacement_code="'echo safe'",
        start_line=3,
        start_character=4,
        end_line=3,
        end_character=len("    input()"),
    )
    assert valid.applicable is True, f"Valid continuation-line fix rejected: {valid.rejection_reason}"
    assert valid.updated_source == "import os\nos.system(\n    'echo safe'\n)\n"

    # 2. Ineffective continuation-line fix (`input()` -> `input().strip()`) must still be rejected.
    still_vuln = validate_applicable_fix(
        source=source,
        file_path="multiline_rce.py",
        language="python",
        finding=finding,
        replacement_code="input().strip()",
        start_line=3,
        start_character=4,
        end_line=3,
        end_character=len("    input()"),
    )
    assert still_vuln.applicable is False, "Ineffective continuation-line fix must be rejected"

    # 3. Unrelated edit outside the resolved multi-line call span (line 5) must still be rejected.
    source_with_tail = source + "x = 1\n"
    unrelated = validate_applicable_fix(
        source=source_with_tail,
        file_path="multiline_rce.py",
        language="python",
        finding=finding,
        replacement_code="2",
        start_line=5,
        start_character=4,
        end_line=5,
        end_character=5,
    )
    assert unrelated.applicable is False, "Edit outside multi-line sink span must be rejected"


def test_wpr_fix_validator_preserves_python_sibling_on_closing_line_of_multiline_call() -> None:
    """PR #18 Codex: fixing a multiline Python call must not classify an untouched closing-line sibling as inside."""
    source = "import os\nos.system(\n    input()\n); os.system(input())\n"
    finding_first = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 2,
        "start_line": 2,
        "end_line": 2,
        "file": "siblings.py",
        "language": "python",
    }

    # 1. Valid fix replacing only the first multiline os.system(...) with print(input()):
    #    the second call shifts to line 2 but stays outside the replacement span -> MUST be accepted.
    valid = validate_applicable_fix(
        source=source,
        file_path="siblings.py",
        language="python",
        finding=finding_first,
        replacement_code="print(input())",
        start_line=2,
        start_character=0,
        end_line=4,
        end_character=1,
    )
    assert valid.applicable is True, f"Valid fix with closing-line sibling rejected: {valid.rejection_reason}"
    assert valid.updated_source == "import os\nprint(input()); os.system(input())\n"

    # 2. Cheating fix targeting the second sibling on line 4 while leaving the selected line-2 finding intact
    #    MUST be rejected.
    second_start = len("); ")
    second_end = len("); os.system(input())")
    cheating = validate_applicable_fix(
        source=source,
        file_path="siblings.py",
        language="python",
        finding=finding_first,
        replacement_code="print(input())",
        start_line=4,
        start_character=second_start,
        end_line=4,
        end_character=second_end,
    )
    assert cheating.applicable is False, "Editing untouched sibling instead of selected multiline finding must fail"

    # 3. Valid fix when the second sibling on line 4 IS the selected finding -> MUST be accepted.
    finding_second = {
        **finding_first,
        "line": 4,
        "start_line": 4,
        "end_line": 4,
    }
    valid_second = validate_applicable_fix(
        source=source,
        file_path="siblings.py",
        language="python",
        finding=finding_second,
        replacement_code="print(input())",
        start_line=4,
        start_character=second_start,
        end_line=4,
        end_character=second_end,
    )
    assert valid_second.applicable is True, (
        f"Valid fix on closing-line sibling rejected: {valid_second.rejection_reason}"
    )
    assert valid_second.updated_source == "import os\nos.system(\n    input()\n); print(input())\n"


def test_wpr_fix_validator_accepts_python_sink_on_continuation_line_of_larger_statement() -> None:
    """PR #18 Codex: sink on a continuation line of a larger statement must keep its own node span."""
    source = "import os\nvalues = [\n    os.system(input())\n]\n"
    findings = analyze_source(source, "list_sink.py", language="python")
    rce_findings = [f for f in findings if str(f.get("type") or "").upper() == "RCE_COMMAND_EXEC"]
    assert rce_findings, f"Expected RCE finding on line 3, got: {findings}"
    finding = rce_findings[0]
    assert finding.get("line") == 3

    col_start = len("    ")
    col_end = len("    os.system(input())")
    valid = validate_applicable_fix(
        source=source,
        file_path="list_sink.py",
        language="python",
        finding=finding,
        replacement_code="print(input())",
        start_line=3,
        start_character=col_start,
        end_line=3,
        end_character=col_end,
    )
    assert valid.applicable is True, f"Valid continuation-line sink fix rejected: {valid.rejection_reason}"
    assert valid.updated_source == "import os\nvalues = [\n    print(input())\n]\n"


def test_wpr_fix_validator_preserves_two_python_sinks_in_same_statement() -> None:
    """PR #18 Codex: two Python sinks in one statement must resolve sink spans before deduplication."""
    source = "import os\nx = (os.system(input()), os.system(input()))\n"
    finding = {
        "type": "RCE_COMMAND_EXEC",
        "rule_id": "RCE_COMMAND_EXEC_PY_AST",
        "severity": "Critical",
        "line": 2,
        "start_line": 2,
        "end_line": 2,
        "file": "tuple_sinks.py",
        "language": "python",
    }
    first_start = len("x = (")
    first_end = len("x = (os.system(input())")

    valid = validate_applicable_fix(
        source=source,
        file_path="tuple_sinks.py",
        language="python",
        finding=finding,
        replacement_code="print(input())",
        start_line=2,
        start_character=first_start,
        end_line=2,
        end_character=first_end,
    )
    assert valid.applicable is True, f"Valid fix on first sink in tuple rejected: {valid.rejection_reason}"
    assert valid.updated_source == "import os\nx = (print(input()), os.system(input()))\n"

    still_vuln = validate_applicable_fix(
        source=source,
        file_path="tuple_sinks.py",
        language="python",
        finding=finding,
        replacement_code="os.system(input().strip())",
        start_line=2,
        start_character=first_start,
        end_line=2,
        end_character=first_end,
    )
    assert still_vuln.applicable is False, "Ineffective fix on first sink in tuple must still be rejected"


def test_wpr_lsp_generate_fix_distinguishes_synthetic_bounds_on_long_python_line(tmp_path: Path) -> None:
    """PR #18 Codex: synthetic 0..999 diagnostic ranges on >=999-char lines must not block fixes past col 999."""
    long_line = 'pad = "' + ("a" * 1000) + '"; os.system(input())'
    source = f"import os\n{long_line}\n"
    call_text = "os.system(input())"
    col_start = long_line.index(call_text)
    col_end = col_start + len(call_text)
    assert col_start > 999

    target = tmp_path / "long_line.py"
    target.write_text(source, encoding="utf-8")
    uri = target.as_uri()

    raw_findings = analyze_source(source, str(target), language="python")
    rce_findings = [f for f in raw_findings if str(f.get("type") or "").upper() == "RCE_COMMAND_EXEC"]
    assert rce_findings
    diag = lsp_server.finding_to_diagnostic(rce_findings[0], uri, source_code=source, file_path=str(target))
    assert isinstance(diag.data, dict) and diag.data.get("syntheticRange") is True

    server = lsp_server.create_server()
    fake_doc = SimpleNamespace(source=source, version=1)
    server.protocol._workspace = SimpleNamespace(get_text_document=lambda _u: fake_doc)
    lsp_server._published_diagnostics_cache[uri] = [diag]
    lsp_server._findings_cache[uri] = rce_findings

    ai_result = SimpleNamespace(
        fixed_code="print(input())",
        confidence=0.95,
        fix_suggestion="Use print instead of os.system.",
        fix_start_line=2,
        fix_start_character=col_start,
        fix_end_line=2,
        fix_end_character=col_end,
        requires_review=True,
        error_code=None,
        error_message=None,
    )

    class _FakeAI:
        enabled = True

        def analyze_finding(
            self, f: dict[str, Any], language: str | None = None, source_code: str | None = None
        ) -> Any:
            return ai_result

    server._ai_analyzer = _FakeAI()  # type: ignore[attr-defined]
    handler = server.protocol.fm.features["aegis/generateFix"]
    try:
        # 1. Explicit synthetic_range=True (Code Action path)
        resp_explicit = handler(
            {
                "uri": uri,
                "rule_id": "RCE_COMMAND_EXEC",
                "start_line": 2,
                "end_line": 2,
                "synthetic_range": True,
                "message": diag.message,
            }
        )
        assert resp_explicit is not None
        assert resp_explicit.get("applicable") is True, f"Explicit synthetic_range rejected: {resp_explicit}"
        assert resp_explicit.get("start_character") == col_start

        # 2. Direct diagnostic range 0..999 without synthetic_range flag (Command Palette path)
        resp_diag = handler(
            {
                "uri": uri,
                "rule_id": "RCE_COMMAND_EXEC",
                "start_line": diag.range.start.line + 1,
                "start_character": diag.range.start.character,
                "end_line": diag.range.end.line + 1,
                "end_character": diag.range.end.character,
                "message": diag.message,
            }
        )
        assert resp_diag is not None
        assert resp_diag.get("applicable") is True, f"Synthetic diagnostic 0..999 rejected: {resp_diag}"
        assert resp_diag.get("start_character") == col_start
    finally:
        lsp_server._published_diagnostics_cache.pop(uri, None)
        lsp_server._findings_cache.pop(uri, None)
