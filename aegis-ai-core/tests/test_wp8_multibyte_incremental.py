"""WP8 reproduction and property tests: multibyte UTF-8 incremental slicing and LSP UTF-16 columns."""

from __future__ import annotations

import random
from typing import Any

from src.analysis.base.encoding_utils import (
    byte_col_to_utf16_col,
    byte_offset_to_char_offset,
    slice_utf8_bytes,
    utf16_col_to_char_col,
)
from src.analysis.incremental_analyzer import IncrementalAnalyzer
from src.analysis.rule_engine import analyze_source
from src.lsp.server import finding_to_diagnostic


def _utf16_len(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def _extract_snippet(source: str, finding: dict[str, Any]) -> str:
    lines = source.splitlines()
    line_no = int(finding.get("line", 0) or 0)
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _canonicalize_findings(source: str, findings: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    rows: list[tuple[Any, ...]] = []
    for item in findings:
        rows.append(
            (
                str(item.get("rule_id") or item.get("type") or ""),
                str(item.get("type") or ""),
                int(item.get("line", 0) or 0),
                int(item.get("start_line", item.get("line", 0)) or 0),
                int(item.get("end_line", item.get("line", 0)) or 0),
                item.get("start_character"),
                item.get("end_character"),
                _extract_snippet(source, item),
            )
        )
    return sorted(rows)


def _run_incremental_scan(
    inc: IncrementalAnalyzer,
    file_path: str,
    code: str,
    language: str,
) -> list[dict[str, Any]]:
    """Mirror LSP server incremental scan pipeline."""
    changed_funcs, full_rescan = inc.get_changed_functions(file_path, code, language)
    if not full_rescan and not changed_funcs:
        cached = inc.get_cached_findings(file_path)
        if cached is not None:
            return cached

    if not full_rescan and changed_funcs:
        partial_source = inc.build_partial_source(file_path, code, language, changed_funcs)
        if partial_source is not None:
            partial_findings = analyze_source(partial_source, file_path, language=language)
            partial_findings = inc.filter_findings_for_functions(
                file_path,
                code,
                language,
                changed_funcs,
                partial_findings,
            )
            merged = inc.merge_partial_findings(
                file_path,
                changed_funcs,
                partial_findings,
                code=code,
                language=language,
            )
            inc.update_cache(file_path, code, language, merged)
            return merged

    full_findings = analyze_source(code, file_path, language=language)
    inc.update_cache(file_path, code, language, full_findings)
    return full_findings


def test_wp8_multibyte_incremental_detects_changed_function_and_matches_full_scan() -> None:
    """Chinese comments, strings, and emoji before functions must not corrupt incremental slicing."""
    header = "\n".join(
        [
            "import os",
            "# 中文安全注释：用于验证多字节字符偏移不会导致增量切片错位 🚀🔥🔒🛡️",
            "# 第二行中文注释：这是一段足够长的中文说明文本，确保 UTF-8 字节数远大于字符数 🎯✨",
            'BANNER = "中文字符串常量：包含表情符号🚀🔥和完整中文描述，测试字节偏移与字符偏移差异"',
            'NOTICE = "继续填充更多中文字符与表情符号🛡️⚡，使后续函数起始字节偏移超过整个文件字符长度"',
            "",
        ]
    )
    base_code = (
        header
        + "def helper_alpha():\n"
        + '    msg = "辅助函数中文日志🚀"\n'
        + "    return msg\n\n"
        + "def helper_beta():\n"
        + '    return "正常逻辑"\n\n'
        + "def process_cmd(user_input):\n"
        + '    note = "安全占位"\n'
        + "    return note\n"
    )
    edited_code = (
        header
        + "def helper_alpha():\n"
        + '    msg = "辅助函数中文日志🚀"\n'
        + "    return msg\n\n"
        + "def helper_beta():\n"
        + '    return "正常逻辑"\n\n'
        + "def process_cmd(user_input):\n"
        + '    note = "执行命令🔥"; os.system(user_input)\n'
        + "    return note\n"
    )

    # Verify the byte offset of process_cmd actually exceeds len(base_code) (the classic trigger)
    assert edited_code.encode("utf-8").index(b"def process_cmd") > len(edited_code) - 100

    inc = IncrementalAnalyzer()
    file_path = "multibyte_service.py"
    initial_full = analyze_source(base_code, file_path, language="python")
    inc.update_cache(file_path, base_code, "python", initial_full)

    changed, full_rescan = inc.get_changed_functions(file_path, edited_code, "python")
    assert full_rescan is False
    assert changed == ["process_cmd"]

    inc_findings = _run_incremental_scan(inc, file_path, edited_code, "python")
    full_findings = analyze_source(edited_code, file_path, language="python")
    assert len(full_findings) >= 1
    assert _canonicalize_findings(edited_code, inc_findings) == _canonicalize_findings(edited_code, full_findings)


def test_wp8_multibyte_utf16_columns_match_lsp_convention() -> None:
    """Columns emitted for findings and LSP diagnostics must follow UTF-16 code units (LSP default)."""
    prefix = '  const 提示 = "中文说明🚀🔥"; '
    vuln_expr = "eval(req.query.code)"
    line_text = f"{prefix}{vuln_expr};"
    js_code = "\n".join(
        [
            "// 中文头部注释 🚀🔥",
            "function handle(req, res) {",
            line_text,
            "}",
        ]
    )

    findings = analyze_source(js_code, "handler.js", language="javascript")
    eval_findings = [f for f in findings if f.get("line") == 3]
    assert eval_findings, f"Expected finding on line 3, got: {findings}"

    finding = eval_findings[0]
    expected_start_utf16 = _utf16_len(prefix)
    expected_end_utf16 = _utf16_len(prefix + vuln_expr)

    assert finding.get("start_character") == expected_start_utf16, (
        f"Expected UTF-16 start column {expected_start_utf16} "
        f"(UTF-8 bytes would be {len(prefix.encode('utf-8'))}), got {finding.get('start_character')}"
    )
    assert finding.get("end_character") == expected_end_utf16, (
        f"Expected UTF-16 end column {expected_end_utf16}, got {finding.get('end_character')}"
    )

    diag = finding_to_diagnostic(finding, "file:///handler.js", source_code=js_code, file_path="handler.js")
    assert diag.range.start.line == 2
    assert diag.range.start.character == expected_start_utf16
    assert diag.range.end.line == 2
    assert diag.range.end.character == expected_end_utf16


def test_wp8_property_random_edits_on_multibyte_files_match_full_scan() -> None:
    """Property test: repeated random edits on multibyte Python and JS files must keep incremental == full."""
    rng = random.Random(20260410)  # noqa: S311 - deterministic seeded PRNG for property test

    # --- Python property test ---
    py_inc = IncrementalAnalyzer()
    py_path = "prop_multibyte.py"
    py_header_lines = [
        "import os",
        "# 顶部中文注释 🚀🔥 用于制造大量多字节字节偏移：一二三四五六七八九十",
        'LABEL = "中文字符串常量✨🛡️"',
    ]
    py_funcs: list[dict[str, Any]] = [
        {"name": "fn_one", "vuln": False, "pad": 1, "prefix": '    tag = "中文一🚀"; '},
        {"name": "fn_two", "vuln": True, "pad": 2, "prefix": '    tag = "中文二🔥"; '},
        {"name": "fn_three", "vuln": False, "pad": 1, "prefix": '    tag = "中文三🔒"; '},
        {"name": "fn_four", "vuln": False, "pad": 1, "prefix": '    tag = "中文四✨"; '},
    ]

    def _render_py() -> str:
        parts = list(py_header_lines) + [""]
        for fn in py_funcs:
            parts.append(f"def {fn['name']}(user_input):")
            for idx in range(fn["pad"]):
                parts.append(f"    # 函数内部中文注释 {idx} 🎯🚀")
            if fn["vuln"]:
                parts.append(f"{fn['prefix']}os.system(user_input)")
            else:
                parts.append(f"{fn['prefix']}result = len(user_input)")
            parts.append("    return True")
            parts.append("")
        return "\n".join(parts)

    code = _render_py()
    _run_incremental_scan(py_inc, py_path, code, "python")

    for step in range(25):
        op = rng.choice(["toggle_vuln", "toggle_pad", "change_prefix", "edit_header", "toggle_two"])
        if op == "toggle_vuln":
            target = rng.choice(py_funcs)
            target["vuln"] = not target["vuln"]
        elif op == "toggle_pad":
            target = rng.choice(py_funcs)
            target["pad"] = rng.randint(0, 4)
        elif op == "change_prefix":
            target = rng.choice(py_funcs)
            target["prefix"] = rng.choice(
                [
                    '    tag = "简体中文🚀"; ',
                    '    tag = "超长中文文本与多个表情符号🔥🔒🛡️✨"; ',
                    "    ",
                ]
            )
        elif op == "edit_header":
            if len(py_header_lines) > 2 and rng.random() < 0.5:
                py_header_lines.pop()
            else:
                py_header_lines.append(f"# 随机插入头部中文注释 step={step} 🚀🔥")
        elif op == "toggle_two":
            for target in rng.sample(py_funcs, 2):
                target["vuln"] = not target["vuln"]

        code = _render_py()
        inc_findings = _run_incremental_scan(py_inc, py_path, code, "python")
        full_findings = analyze_source(code, py_path, language="python")
        assert _canonicalize_findings(code, inc_findings) == _canonicalize_findings(code, full_findings), (
            f"Python mismatch at step {step} ({op}):\ninc={inc_findings}\nfull={full_findings}"
        )

    # --- JavaScript property test ---
    js_inc = IncrementalAnalyzer()
    js_path = "prop_multibyte.js"
    js_header_lines = [
        "// 顶部中文说明 🚀🔥 一二三四五六七八九十",
        'const 标题 = "多字节前端测试✨🛡️";',
    ]
    js_funcs: list[dict[str, Any]] = [
        {"name": "routeA", "vuln": False, "pad": 1, "prefix": '  const 说明 = "中文A🚀"; '},
        {"name": "routeB", "vuln": True, "pad": 2, "prefix": '  const 说明 = "中文B🔥"; '},
        {"name": "routeC", "vuln": False, "pad": 1, "prefix": '  const 说明 = "中文C🔒"; '},
        {"name": "routeD", "vuln": False, "pad": 1, "prefix": '  const 说明 = "中文D✨"; '},
    ]

    def _render_js() -> str:
        parts = list(js_header_lines) + [""]
        for fn in js_funcs:
            parts.append(f"function {fn['name']}(req, res) {{")
            for idx in range(fn["pad"]):
                parts.append(f"  // 内部中文注释 {idx} 🎯🚀")
            if fn["vuln"]:
                parts.append(f"{fn['prefix']}eval(req.query.payload);")
            else:
                parts.append(f"{fn['prefix']}res.json({{ ok: true }});")
            parts.append("}")
            parts.append("")
        return "\n".join(parts)

    js_code = _render_js()
    _run_incremental_scan(js_inc, js_path, js_code, "javascript")

    for step in range(25):
        op = rng.choice(["toggle_vuln", "toggle_pad", "change_prefix", "edit_header"])
        if op == "toggle_vuln":
            target = rng.choice(js_funcs)
            target["vuln"] = not target["vuln"]
        elif op == "toggle_pad":
            target = rng.choice(js_funcs)
            target["pad"] = rng.randint(0, 4)
        elif op == "change_prefix":
            target = rng.choice(js_funcs)
            target["prefix"] = rng.choice(
                [
                    '  const 说明 = "中文🚀"; ',
                    '  const 说明 = "更长的中文与表情符号🔥🔒🛡️✨"; ',
                    "  ",
                ]
            )
        elif op == "edit_header":
            if len(js_header_lines) > 2 and rng.random() < 0.5:
                js_header_lines.pop()
            else:
                js_header_lines.append(f"// 随机头部中文注释 step={step} 🚀🔥")

        js_code = _render_js()
        inc_findings = _run_incremental_scan(js_inc, js_path, js_code, "javascript")
        full_findings = analyze_source(js_code, js_path, language="javascript")
        assert _canonicalize_findings(js_code, inc_findings) == _canonicalize_findings(js_code, full_findings), (
            f"JS mismatch at step {step} ({op}):\ninc={inc_findings}\nfull={full_findings}"
        )


def test_wp8_encoding_utils_multibyte_roundtrip() -> None:
    """Unified encoding helpers must convert UTF-8 byte offsets, char indices, and UTF-16 columns accurately."""
    line = 'const 标题 = "中文🚀"; eval(x);'
    eval_char_idx = line.index("eval")
    eval_byte_idx = len(line[:eval_char_idx].encode("utf-8"))
    eval_utf16_idx = len(line[:eval_char_idx].encode("utf-16-le")) // 2

    assert byte_offset_to_char_offset(line, eval_byte_idx) == eval_char_idx
    assert byte_col_to_utf16_col(line, eval_byte_idx) == eval_utf16_idx
    assert utf16_col_to_char_col(line, eval_utf16_idx) == eval_char_idx
    assert slice_utf8_bytes(line.encode("utf-8"), eval_byte_idx, eval_byte_idx + 7) == "eval(x)"
