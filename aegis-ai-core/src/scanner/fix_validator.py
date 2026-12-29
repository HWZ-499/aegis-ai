"""AST-verified code fix validator (WP7 + WP-R + scope freeze).

Frozen auto-apply scope:
  - Missing exact AST character range (on finding or replacement) -> REJECT (text guidance only).
  - Multiple findings of the same vulnerability class on the same line -> REJECT (text guidance only).
  - Multiline target (finding or target range spans multiple lines) -> REJECT (text guidance only).

Any retained applicable fix must also satisfy all 4 invariants:
  1. Replaces an exact single-line AST node span (no whole-line replacement).
  2. Re-parses with zero syntax errors.
  3. Eliminates the specific selected finding (verified by location & rule config, rejecting if unreproduced).
  4. Introduces zero new findings anywhere in the file (accounting for line shifts outside the edited span).
"""

from __future__ import annotations

import ast
import logging
import re
import warnings
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..analysis.base.encoding_utils import (
    byte_col_to_utf16_col,
    split_source_lines,
    utf16_col_to_char_col,
)
from ..analysis.languages import EXTENSION_LANGUAGE_MAP
from .local_fix import is_cpp_context

logger = logging.getLogger(__name__)

_NEWLINE_RE = re.compile(r"\r\n|\n|\r")

_PYTHON_BLOCK_NODES: tuple[type[ast.AST], ...] = tuple(
    cls
    for cls in (
        ast.Module,
        ast.Interactive,
        ast.Expression,
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.For,
        ast.AsyncFor,
        ast.While,
        ast.If,
        ast.With,
        ast.AsyncWith,
        ast.Try,
        ast.ExceptHandler,
        getattr(ast, "Match", None),
        getattr(ast, "match_case", None),
        getattr(ast, "TryStar", None),
    )
    if cls is not None
)

_TS_BLOCK_NODE_TYPES: frozenset[str] = frozenset(
    {
        "module",
        "program",
        "source_file",
        "compilation_unit",
        "block",
        "statement_block",
        "compound_statement",
        "class_declaration",
        "class_definition",
        "function_declaration",
        "function_definition",
        "method_declaration",
        "if_statement",
        "for_statement",
        "for_in_statement",
        "while_statement",
        "do_statement",
        "try_statement",
        "catch_clause",
        "finally_clause",
        "switch_statement",
        "switch_expression",
        "with_statement",
        "namespace_definition",
        "interface_declaration",
    }
)


@dataclass(frozen=True)
class FixValidationResult:
    """Outcome of verifying whether a proposed code fix is safe to apply."""

    applicable: bool
    rejection_reason: str | None = None
    updated_source: str | None = None
    start_line: int | None = None
    start_character: int | None = None
    end_line: int | None = None
    end_character: int | None = None


def _line_col_to_offset(
    source: str, line_1based: int, col_0based_utf16: int, *, normalize_cr: bool = False
) -> int | None:
    """Convert 1-based line and 0-based UTF-16 column into a Python ``str`` offset."""
    if line_1based < 1 or col_0based_utf16 < 0:
        return None
    lines = split_source_lines(source, keepends=True, normalize_cr=normalize_cr)
    if line_1based > len(lines):
        if line_1based == len(lines) + 1 and col_0based_utf16 == 0:
            return len(source)
        return None
    raw_line = lines[line_1based - 1]
    line_body = (
        raw_line[:-2] if raw_line.endswith("\r\n") else (raw_line[:-1] if raw_line.endswith(("\n", "\r")) else raw_line)
    )
    max_utf16 = len(line_body.encode("utf-16-le")) // 2
    if col_0based_utf16 > max_utf16:
        return None
    char_col = utf16_col_to_char_col(line_body, col_0based_utf16)
    return sum(len(item) for item in lines[: line_1based - 1]) + char_col


def _python_ast_spans(source: str) -> set[tuple[int, int, int, int]]:
    """Collect exact (start_line, start_utf16_col, end_line, end_utf16_col) spans of Python AST nodes."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
    except SyntaxError:
        return set()

    source_lines = split_source_lines(source, normalize_cr=True)

    def _to_utf16(line_no: int, byte_col: int) -> int:
        if 1 <= line_no <= len(source_lines):
            return byte_col_to_utf16_col(source_lines[line_no - 1], byte_col)
        return byte_col

    spans: set[tuple[int, int, int, int]] = set()
    for node in ast.walk(tree):
        start_line = getattr(node, "lineno", None)
        end_line = getattr(node, "end_lineno", None)
        start_col = getattr(node, "col_offset", None)
        end_col = getattr(node, "end_col_offset", None)
        if (
            isinstance(start_line, int)
            and isinstance(end_line, int)
            and isinstance(start_col, int)
            and isinstance(end_col, int)
        ):
            spans.add(
                (
                    start_line,
                    _to_utf16(start_line, start_col),
                    end_line,
                    _to_utf16(end_line, end_col),
                )
            )
    return spans


def _tree_sitter_parse(source: str, language: str) -> Any | None:
    """Parse source with Tree-sitter for syntax and span checks."""
    try:
        from ..analysis.tree_sitter_runtime import get_thread_parser
    except ImportError:
        return None

    lang_key = language.lower().strip()
    if lang_key not in {"python", "javascript", "typescript", "php", "java", "go"}:
        return None
    try:
        parser = get_thread_parser(lang_key)
    except (RuntimeError, ValueError, OSError):
        return None
    if parser is None:
        return None
    try:
        return parser.parse(source.encode("utf-8"))
    except (RuntimeError, ValueError, TypeError):
        return None


def _tree_sitter_ast_spans(source: str, language: str) -> set[tuple[int, int, int, int]]:
    """Collect (start_line_1based, start_utf16_col, end_line_1based, end_utf16_col) spans via Tree-sitter."""
    tree = _tree_sitter_parse(source, language)
    if tree is None or tree.root_node is None:
        return set()

    source_lines = split_source_lines(source)

    def _to_utf16(line_no_1based: int, byte_col: int) -> int:
        if 1 <= line_no_1based <= len(source_lines):
            return byte_col_to_utf16_col(source_lines[line_no_1based - 1], byte_col)
        return byte_col

    spans: set[tuple[int, int, int, int]] = set()
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.is_named and node.type not in {"module", "program", "source_file", "compilation_unit"}:
            s_line = node.start_point[0] + 1
            e_line = node.end_point[0] + 1
            s_char = _to_utf16(s_line, node.start_point[1])
            e_char = _to_utf16(e_line, node.end_point[1])
            spans.add((s_line, s_char, e_line, e_char))
        stack.extend(node.children)
    return spans


def _has_syntax_error(source: str, language: str) -> bool:
    """Return True if the updated source cannot be cleanly parsed."""
    lang = language.lower().strip()
    if lang == "python":
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                ast.parse(source)
        except SyntaxError:
            return True

    tree = _tree_sitter_parse(source, lang)
    if tree is not None and tree.root_node is not None and bool(getattr(tree.root_node, "has_error", False)):
        return True
    return False


def _matches_ast_span(
    source: str,
    language: str,
    start_line: int,
    start_character: int,
    end_line: int,
    end_character: int,
) -> bool:
    """Verify the target span matches a real AST node and is not a whole-line overwrite."""
    target = (start_line, start_character, end_line, end_character)
    lang = language.lower().strip()
    if lang == "python":
        if target in _python_ast_spans(source):
            return True
    return target in _tree_sitter_ast_spans(source, lang)


def _normalize_finding_key(finding: dict[str, Any]) -> tuple[str, str]:
    ftype = str(finding.get("type") or "").strip().upper()
    rule_id = str(finding.get("rule_id") or ftype).strip().upper()
    return (ftype, rule_id)


def _finding_matches_target_kind(candidate: dict[str, Any], target_finding: dict[str, Any]) -> bool:
    target_type = str(target_finding.get("type") or "").strip().upper()
    target_rule = str(target_finding.get("rule_id") or "").strip().upper()
    cand_type = str(candidate.get("type") or "").strip().upper()
    cand_rule = str(candidate.get("rule_id") or "").strip().upper()
    if target_rule and cand_rule == target_rule:
        return True
    if target_type and cand_type == target_type:
        return True
    return False


def _finding_line_span(finding: dict[str, Any]) -> tuple[int, int]:
    start_line = int(finding.get("start_line") or finding.get("line") or 0)
    end_line = int(finding.get("end_line") or finding.get("line") or start_line)
    if end_line < start_line:
        end_line = start_line
    return start_line, end_line


def _line_ast_end_map(source: str, language: str) -> dict[int, int]:
    """Map each 1-based line to the max end line of non-block AST nodes starting on that line."""
    lang = language.lower().strip()
    line_ends: dict[int, int] = {}
    if lang == "python":
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(source)
        except SyntaxError:
            return line_ends
        for node in ast.walk(tree):
            if isinstance(node, _PYTHON_BLOCK_NODES):
                continue
            start_line = getattr(node, "lineno", None)
            end_line = getattr(node, "end_lineno", None)
            if isinstance(start_line, int) and isinstance(end_line, int) and end_line > line_ends.get(start_line, 0):
                line_ends[start_line] = end_line
        return line_ends

    ts_tree = _tree_sitter_parse(source, lang)
    if ts_tree is None or ts_tree.root_node is None:
        return line_ends
    stack = [ts_tree.root_node]
    while stack:
        node = stack.pop()
        if node.is_named and node.type not in _TS_BLOCK_NODE_TYPES:
            s_line = node.start_point[0] + 1
            e_line = node.end_point[0] + 1
            if e_line > line_ends.get(s_line, 0):
                line_ends[s_line] = e_line
        stack.extend(node.children)
    return line_ends


def _resolved_finding_line_span(
    finding: dict[str, Any],
    source_lines: list[str] | None,
    line_end_map: dict[int, int] | None,
) -> tuple[int, int]:
    """Expand incomplete single-line findings to the multi-line AST span starting on that line."""
    start_line, end_line = _finding_line_span(finding)
    if start_line <= 0 or not line_end_map:
        return start_line, end_line
    sc, ec = _finding_char_span(finding, source_lines)
    if end_line == start_line and (sc is None or ec is None):
        expanded_end = line_end_map.get(start_line, end_line)
        if expanded_end > end_line:
            return start_line, expanded_end
    return start_line, end_line


def _finding_char_span(
    finding: dict[str, Any],
    source_lines: list[str] | None = None,
) -> tuple[int | None, int | None]:
    if finding.get("synthetic_range") is True:
        return None, None
    sc = finding.get("start_character")
    ec = finding.get("end_character")
    start_c = int(sc) if isinstance(sc, int) and not isinstance(sc, bool) and sc >= 0 else None
    end_c = int(ec) if isinstance(ec, int) and not isinstance(ec, bool) and ec >= 0 else None
    if start_c == 0 and end_c == 999:
        # 0..999 is the whole-line sentinel only when the line itself is shorter than 999 UTF-16 units.
        _, end_line = _finding_line_span(finding)
        if source_lines is None or not (1 <= end_line <= len(source_lines)):
            return None, None
        line_utf16_len = len(source_lines[end_line - 1].encode("utf-16-le")) // 2
        if line_utf16_len < 999:
            return None, None
    return start_c, end_c


def _ranges_overlap(
    a_start_line: int,
    a_start_char: int | None,
    a_end_line: int,
    a_end_char: int | None,
    b_start_line: int,
    b_start_char: int,
    b_end_line: int,
    b_end_char: int,
) -> bool:
    if a_end_line < b_start_line or a_start_line > b_end_line:
        return False
    if a_start_char is None or a_end_char is None:
        return True
    if a_end_line == b_start_line and a_end_char <= b_start_char:
        return False
    if a_start_line == b_end_line and a_start_char >= b_end_char:
        return False
    return True


def _finding_matches_selected_location(
    candidate: dict[str, Any],
    target_finding: dict[str, Any],
    source_lines: list[str] | None = None,
) -> bool:
    if not _finding_matches_target_kind(candidate, target_finding):
        return False
    cand_s_line, cand_e_line = _finding_line_span(candidate)
    targ_s_line, targ_e_line = _finding_line_span(target_finding)
    cand_sc, cand_ec = _finding_char_span(candidate, source_lines)
    targ_sc, targ_ec = _finding_char_span(target_finding, source_lines)
    if targ_s_line == targ_e_line and (targ_sc is None or targ_ec is None):
        cand_line = int(candidate.get("line") or cand_s_line)
        return cand_s_line == targ_s_line or cand_line == targ_s_line
    if cand_e_line < targ_s_line or cand_s_line > targ_e_line:
        return False
    if cand_sc is not None and cand_ec is not None and targ_sc is not None and targ_ec is not None:
        if cand_e_line == targ_s_line and cand_ec <= targ_sc:
            return False
        if cand_s_line == targ_e_line and cand_sc >= targ_ec:
            return False
    return True


def _filter_disabled(findings: list[dict[str, Any]], disabled_rules: set[str] | None) -> list[dict[str, Any]]:
    if not disabled_rules:
        return findings
    disabled_upper = {r.strip().upper() for r in disabled_rules if r}
    return [
        f
        for f in findings
        if str(f.get("type") or "").strip().upper() not in disabled_upper
        and str(f.get("rule_id") or "").strip().upper() not in disabled_upper
    ]


def validate_applicable_fix(
    *,
    source: str,
    file_path: str,
    language: str | None,
    finding: dict[str, Any],
    replacement_code: str | None,
    start_line: int | None,
    start_character: int | None,
    end_line: int | None,
    end_character: int | None,
    is_example: bool = False,
    extra_rule_dirs: list[Path] | None = None,
    rules_allowed_root: Path | None = None,
    include_dsl: bool = True,
    disabled_rules: set[str] | None = None,
) -> FixValidationResult:
    """Validate a candidate code fix against all WP7/WP-R safety invariants."""
    if is_cpp_context(finding, language):
        return FixValidationResult(
            applicable=False,
            rejection_reason="C/C++ automatic fix application is disabled; review text guidance only.",
        )

    if is_example:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Example/template fixes are display-only and cannot be auto-applied.",
        )

    if not replacement_code or not replacement_code.strip():
        return FixValidationResult(
            applicable=False,
            rejection_reason="Empty replacement code cannot be applied.",
        )

    if start_line is None or end_line is None or start_character is None or end_character is None:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: exact AST node character range is required (whole-line replacement is disallowed).",
        )

    lang = (language or EXTENSION_LANGUAGE_MAP.get(Path(file_path).suffix.lower(), "") or "").lower().strip()
    if not lang:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: unsupported language for AST verification.",
        )

    before_lines = split_source_lines(source, normalize_cr=(lang == "python"))
    before_line_end_map = _line_ast_end_map(source, lang)

    # Scope freeze rule 1: The selected finding itself must carry an exact, non-synthetic AST character range.
    target_s_line, target_e_line = _finding_line_span(finding)
    target_sc, target_ec = _finding_char_span(finding, before_lines)
    if target_s_line <= 0 or target_sc is None or target_ec is None or finding.get("synthetic_range") is True:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: selected finding lacks an exact AST character range; review text guidance only.",
        )

    # Scope freeze rule 2: Reject any multiline target (either finding span or replacement target span).
    if target_e_line > target_s_line or end_line > start_line:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: multiline target is outside auto-apply scope; review text guidance only.",
        )

    # Verify the selected finding span itself corresponds to a real AST node span.
    if not _matches_ast_span(source, lang, target_s_line, target_sc, target_e_line, target_ec):
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: selected finding range does not match an exact AST node span; review text guidance only.",
        )

    # Verify the proposed edit range actually overlaps the selected finding.
    if not _ranges_overlap(
        target_s_line,
        target_sc,
        target_e_line,
        target_ec,
        start_line,
        start_character,
        end_line,
        end_character,
    ):
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: replacement range does not overlap the selected finding.",
        )

    # Invariant 1: Replacement span must correspond to an exact AST node range.
    if not _matches_ast_span(source, lang, start_line, start_character, end_line, end_character):
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: target range does not match an AST node span (whole-line replacement is disallowed).",
        )

    start_offset = _line_col_to_offset(source, start_line, start_character, normalize_cr=(lang == "python"))
    end_offset = _line_col_to_offset(source, end_line, end_character, normalize_cr=(lang == "python"))
    if start_offset is None or end_offset is None or end_offset <= start_offset:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: invalid character offsets for target AST span.",
        )

    updated_source = source[:start_offset] + replacement_code + source[end_offset:]

    # Invariant 2: Updated source must re-parse without syntax errors.
    if _has_syntax_error(updated_source, lang):
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: applying replacement introduces a syntax error.",
        )

    # Invariants 3 & 4: Re-scan with the exact same rule configuration (including custom rules_dirs/.aegis/rules).
    from ..analysis.rule_engine import analyze_source

    try:
        before_findings = _filter_disabled(
            analyze_source(
                source,
                file_path,
                language=lang,
                include_dsl=include_dsl,
                extra_rule_dirs=extra_rule_dirs,
                rules_allowed_root=rules_allowed_root,
                position_aware_dedup=True,
            ),
            disabled_rules,
        )
        after_findings = _filter_disabled(
            analyze_source(
                updated_source,
                file_path,
                language=lang,
                include_dsl=include_dsl,
                extra_rule_dirs=extra_rule_dirs,
                rules_allowed_root=rules_allowed_root,
                position_aware_dedup=True,
            ),
            disabled_rules,
        )
    except (RuntimeError, ValueError, KeyError, TypeError, OSError) as exc:
        logger.debug("Fix re-scan verification failed for %s: %s", file_path, exc)
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: could not verify updated code with scanner.",
        )

    # WP-R (3a): Reject if the target finding cannot be reproduced in before_findings at its location.
    matched_before_targets = [
        f for f in before_findings if _finding_matches_selected_location(f, finding, before_lines)
    ]
    if not matched_before_targets:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: target finding could not be reproduced under the active rule configuration.",
        )

    # Scope freeze rule 2 (post-rescan): Reject if the reproduced target finding spans multiple lines.
    for item in matched_before_targets:
        cand_s_line, cand_e_line = _resolved_finding_line_span(item, before_lines, before_line_end_map)
        if cand_e_line > cand_s_line:
            return FixValidationResult(
                applicable=False,
                rejection_reason="Fix rejected: multiline target is outside auto-apply scope; review text guidance only.",
            )

    # Scope freeze rule 3: Reject when multiple findings of the same vulnerability class exist on the target line.
    same_line_same_kind = [
        item
        for item in before_findings
        if _finding_matches_target_kind(item, finding)
        and (
            _resolved_finding_line_span(item, before_lines, before_line_end_map)[0]
            <= target_s_line
            <= _resolved_finding_line_span(item, before_lines, before_line_end_map)[1]
        )
    ]
    if len(same_line_same_kind) > 1:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: multiple findings of the same vulnerability class on the same line; review text guidance only.",
        )

    # Confirm the edit range actually overlaps at least one reproduced target finding using its resolved span.
    if not any(
        _ranges_overlap(
            *_resolved_finding_line_span(item, before_lines, before_line_end_map)[:1],
            _finding_char_span(item, before_lines)[0],
            _resolved_finding_line_span(item, before_lines, before_line_end_map)[1],
            _finding_char_span(item, before_lines)[1],
            start_line,
            start_character,
            end_line,
            end_character,
        )
        for item in matched_before_targets
    ):
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: replacement range does not overlap the selected finding.",
        )

    # WP-R (3b): Location-aware matching accounting for edit line delta (never rely on file-wide counts).
    after_lines = split_source_lines(updated_source, normalize_cr=(lang == "python"))
    after_line_end_map = _line_ast_end_map(updated_source, lang)
    old_newline_count = end_line - start_line
    new_newline_count = len(_NEWLINE_RE.findall(replacement_code))
    line_delta = new_newline_count - old_newline_count
    post_edit_end_line = start_line + new_newline_count
    if new_newline_count == 0:
        post_edit_end_char = start_character + (len(replacement_code.encode("utf-16-le")) // 2)
    else:
        last_segment = split_source_lines(replacement_code, normalize_cr=True)
        tail = last_segment[-1] if last_segment and not replacement_code.endswith(("\n", "\r")) else ""
        post_edit_end_char = len(tail.encode("utf-16-le")) // 2

    before_inside: list[dict[str, Any]] = []
    expected_outside: Counter[tuple[tuple[str, str], int]] = Counter()
    for item in before_findings:
        s_line, e_line = _resolved_finding_line_span(item, before_lines, before_line_end_map)
        sc, ec = _finding_char_span(item, before_lines)
        if _ranges_overlap(s_line, sc, e_line, ec, start_line, start_character, end_line, end_character):
            before_inside.append(item)
        else:
            shifted_line = (
                s_line + line_delta
                if (s_line > end_line or (s_line == end_line and sc is not None and sc >= end_character))
                else s_line
            )
            expected_outside[(_normalize_finding_key(item), shifted_line)] += 1

    after_inside: list[dict[str, Any]] = []
    actual_outside: Counter[tuple[tuple[str, str], int]] = Counter()
    for item in after_findings:
        s_line, e_line = _resolved_finding_line_span(item, after_lines, after_line_end_map)
        sc, ec = _finding_char_span(item, after_lines)
        if _ranges_overlap(s_line, sc, e_line, ec, start_line, start_character, post_edit_end_line, post_edit_end_char):
            after_inside.append(item)
        else:
            actual_outside[(_normalize_finding_key(item), s_line)] += 1

    # Invariant 3: No finding matching the selected vulnerability class may remain inside the replaced AST span.
    if any(_finding_matches_target_kind(item, finding) for item in after_inside):
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: original vulnerability finding is still present inside the replaced span.",
        )

    # Invariant 4a: No new finding may appear outside the edited span at any line (after accounting for line_delta).
    for (key, line_no), count in actual_outside.items():
        if count > expected_outside.get((key, line_no), 0):
            return FixValidationResult(
                applicable=False,
                rejection_reason=f"Fix rejected: replacement introduced a new finding ({key[0] or key[1]}) at line {line_no}.",
            )

    # Invariant 4b: No new finding of any kind may appear inside the edited span beyond pre-existing non-target findings.
    before_inside_non_target = Counter(
        _normalize_finding_key(item) for item in before_inside if not _finding_matches_target_kind(item, finding)
    )
    after_inside_counts = Counter(_normalize_finding_key(item) for item in after_inside)
    for key, count in after_inside_counts.items():
        if count > before_inside_non_target.get(key, 0):
            return FixValidationResult(
                applicable=False,
                rejection_reason=f"Fix rejected: replacement introduced a new finding ({key[0] or key[1]}).",
            )

    return FixValidationResult(
        applicable=True,
        updated_source=updated_source,
        start_line=start_line,
        start_character=start_character,
        end_line=end_line,
        end_character=end_character,
    )


__all__ = [
    "FixValidationResult",
    "validate_applicable_fix",
]
