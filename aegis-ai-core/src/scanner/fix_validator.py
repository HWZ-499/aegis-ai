"""AST-verified code fix validator (WP7).

Any retained applicable fix must satisfy all 4 invariants:
  1. Replaces an exact AST node span (no whole-line replacement).
  2. Re-parses with zero syntax errors.
  3. Eliminates the original finding.
  4. Introduces zero new findings.
"""

from __future__ import annotations

import ast
import logging
import warnings
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..analysis.languages import EXTENSION_LANGUAGE_MAP
from .local_fix import is_cpp_context

logger = logging.getLogger(__name__)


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


def _line_col_to_offset(source: str, line_1based: int, col_0based: int) -> int | None:
    """Convert 1-based line and 0-based character column into a Python str offset."""
    if line_1based < 1 or col_0based < 0:
        return None
    lines = source.splitlines(keepends=True)
    if line_1based > len(lines):
        if line_1based == len(lines) + 1 and col_0based == 0:
            return len(source)
        return None
    line_text = lines[line_1based - 1].rstrip("\r\n")
    if col_0based > len(line_text):
        return None
    return sum(len(item) for item in lines[: line_1based - 1]) + col_0based


def _python_ast_spans(source: str) -> set[tuple[int, int, int, int]]:
    """Collect exact (start_line, start_char, end_line, end_char) spans of Python AST nodes."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source)
    except SyntaxError:
        return set()

    line_bytes = [line.encode("utf-8") for line in source.splitlines()]

    def _byte_col_to_char_col(line_no: int, byte_col: int) -> int:
        if 1 <= line_no <= len(line_bytes):
            return len(line_bytes[line_no - 1][:byte_col].decode("utf-8", errors="ignore"))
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
                    _byte_col_to_char_col(start_line, start_col),
                    end_line,
                    _byte_col_to_char_col(end_line, end_col),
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
    except Exception:  # Boundary: optional grammar availability
        return None
    if parser is None:
        return None
    try:
        return parser.parse(source.encode("utf-8"))
    except Exception:  # Boundary: parser runtime failure
        return None


def _tree_sitter_ast_spans(source: str, language: str) -> set[tuple[int, int, int, int]]:
    """Collect (start_line_1based, start_char, end_line_1based, end_char) spans via Tree-sitter."""
    tree = _tree_sitter_parse(source, language)
    if tree is None or tree.root_node is None:
        return set()

    line_bytes = [line.encode("utf-8") for line in source.splitlines()]

    def _byte_col_to_char_col(line_no_1based: int, byte_col: int) -> int:
        if 1 <= line_no_1based <= len(line_bytes):
            return len(line_bytes[line_no_1based - 1][:byte_col].decode("utf-8", errors="ignore"))
        return byte_col

    spans: set[tuple[int, int, int, int]] = set()
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.is_named and node.type not in {"module", "program", "source_file", "compilation_unit"}:
            s_line = node.start_point[0] + 1
            e_line = node.end_point[0] + 1
            s_char = _byte_col_to_char_col(s_line, node.start_point[1])
            e_char = _byte_col_to_char_col(e_line, node.end_point[1])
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


def _finding_matches_target(candidate: dict[str, Any], target_finding: dict[str, Any]) -> bool:
    target_type = str(target_finding.get("type") or "").strip().upper()
    target_rule = str(target_finding.get("rule_id") or "").strip().upper()
    cand_type = str(candidate.get("type") or "").strip().upper()
    cand_rule = str(candidate.get("rule_id") or "").strip().upper()
    if target_rule and cand_rule == target_rule:
        return True
    if target_type and cand_type == target_type:
        return True
    return False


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
) -> FixValidationResult:
    """Validate a candidate code fix against all WP7 safety invariants."""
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

    # Invariant 1: Replacement span must correspond to an exact AST node range.
    if not _matches_ast_span(source, lang, start_line, start_character, end_line, end_character):
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: target range does not match an AST node span (whole-line replacement is disallowed).",
        )

    start_offset = _line_col_to_offset(source, start_line, start_character)
    end_offset = _line_col_to_offset(source, end_line, end_character)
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

    # Invariants 3 & 4: Re-scan to verify original finding disappeared and no new findings appeared.
    from ..analysis.rule_engine import analyze_source

    try:
        before_findings = analyze_source(source, file_path, language=lang)
        after_findings = analyze_source(updated_source, file_path, language=lang)
    except Exception as exc:  # Boundary: scanner failure must reject apply
        logger.debug("Fix re-scan verification failed for %s: %s", file_path, exc)
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: could not verify updated code with scanner.",
        )

    before_target_count = sum(1 for item in before_findings if _finding_matches_target(item, finding))
    after_target_count = sum(1 for item in after_findings if _finding_matches_target(item, finding))
    if before_target_count > 0 and after_target_count >= before_target_count:
        return FixValidationResult(
            applicable=False,
            rejection_reason="Fix rejected: original vulnerability finding is still present after replacement.",
        )

    before_counts = Counter(_normalize_finding_key(item) for item in before_findings)
    after_counts = Counter(_normalize_finding_key(item) for item in after_findings)
    for key, count in after_counts.items():
        if count > before_counts.get(key, 0):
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
