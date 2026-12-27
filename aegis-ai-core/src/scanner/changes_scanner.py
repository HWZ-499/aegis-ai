"""P1 scan_changes service: compare base commit against current worktree for Python core rules."""

from __future__ import annotations

import ast
import io
import tokenize
import warnings
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from src.analysis.analyzers.python_analyzer import PythonAnalyzer
from src.analysis.rule_engine import get_default_rules_for_language
from src.scanner.git_changes import (
    REGULAR_FILE_MODES,
    FileEncodingError,
    FileReadError,
    GitChangeEntry,
    GitCollectionError,
    UnsupportedFileError,
    collect_git_changes,
    decode_utf8_source,
    is_python_path,
    read_base_blob,
    read_worktree_regular_file,
    verify_deleted_path_ancestors,
)

SCHEMA_VERSION = "1.0"
TOOL_NAME = "scan_changes"
PROFILE_NAME = "python-core-v1"

StatusCode = Literal["complete", "no_changes", "out_of_scope", "partial", "failed"]
ErrorCode = Literal["not_repository", "invalid_base", "git_error", "internal_error"]
FileIssue = Literal[
    "out_of_scope",
    "unsupported_file",
    "read_error",
    "encoding_error",
    "parse_error",
    "analysis_error",
]
FindingState = Literal["new", "existing", "no_longer_detected"]
SeverityLevel = Literal["Critical", "High", "Medium", "Low", "Info"]

_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

_STATE_SORT_ORDER: dict[str, int] = {
    "new": 0,
    "existing": 1,
    "no_longer_detected": 2,
}

_IGNORED_TOKEN_TYPES: frozenset[int] = frozenset(
    {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
)

TokenKey = tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class _StatementSpan:
    start_line: int
    start_col: int
    end_line: int
    end_col: int


@dataclass(frozen=True)
class _IndexedToken:
    start_line: int
    start_col: int
    end_line: int
    end_col: int
    tok_type: int
    tok_string: str


@dataclass(frozen=True)
class _NormalizedRawFinding:
    rule_id: str
    severity: SeverityLevel
    line: int
    sort_col: int
    content_key: TokenKey
    order: int


class _ContentFingerprinter:
    """Build in-memory lexical signatures for Python findings, ignoring comments/whitespace/line numbers."""

    def __init__(self, source: str) -> None:
        normalized = source.replace("\r\n", "\n").replace("\r", "\n")
        self._lines = normalized.splitlines()
        self._tokens: list[_IndexedToken] = []
        self._tokens_by_line: dict[int, list[_IndexedToken]] = defaultdict(list)
        self._simple_stmts: list[_StatementSpan] = []

        for tok in tokenize.generate_tokens(io.StringIO(normalized).readline):
            if tok.type in _IGNORED_TOKEN_TYPES:
                continue
            indexed = _IndexedToken(
                start_line=tok.start[0],
                start_col=tok.start[1],
                end_line=tok.end[0],
                end_col=tok.end[1],
                tok_type=tok.type,
                tok_string=tok.string,
            )
            self._tokens.append(indexed)
            self._tokens_by_line[tok.start[0]].append(indexed)

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(normalized)
        self._line_bytes = [line.encode("utf-8") for line in self._lines]

        for node in ast.walk(tree):
            if isinstance(node, ast.stmt) and not hasattr(node, "body") and not hasattr(node, "cases"):
                start_line = getattr(node, "lineno", None)
                end_line = getattr(node, "end_lineno", None) or start_line
                raw_start_col = getattr(node, "col_offset", 0)
                raw_end_col = getattr(node, "end_col_offset", None)
                if start_line is not None and end_line is not None:
                    s_line = int(start_line)
                    e_line = int(end_line)
                    self._simple_stmts.append(
                        _StatementSpan(
                            start_line=s_line,
                            start_col=self._byte_col_to_char_col(s_line, raw_start_col, default=0),
                            end_line=e_line,
                            end_col=self._byte_col_to_char_col(e_line, raw_end_col, default=1_000_000),
                        )
                    )

    def _byte_col_to_char_col(self, line_no: int, byte_col: int | None, *, default: int) -> int:
        if byte_col is None:
            return default
        if 1 <= line_no <= len(self._line_bytes):
            return len(self._line_bytes[line_no - 1][:byte_col].decode("utf-8", errors="ignore"))
        return byte_col

    def key_for_location(
        self,
        line: int,
        column: int = 0,
        ast_span: tuple[int, int, int, int | None] | None = None,
    ) -> TokenKey:
        """Return an in-memory lexical token tuple for the hit statement or line."""
        lookup_col = column
        if ast_span is not None and ast_span[0] == line:
            lookup_col = self._byte_col_to_char_col(ast_span[0], ast_span[1], default=column)

        span = self._find_simple_statement(line, lookup_col, has_explicit_col=(ast_span is not None or column > 0))
        if span is not None:
            selected = [
                (tok.tok_type, tok.tok_string)
                for tok in self._tokens
                if (span.start_line, span.start_col) <= (tok.start_line, tok.start_col)
                and (tok.end_line, tok.end_col) <= (span.end_line, span.end_col)
            ]
            if selected:
                return tuple(selected)

        if ast_span is not None:
            span_start = (ast_span[0], self._byte_col_to_char_col(ast_span[0], ast_span[1], default=0))
            span_end = (ast_span[2], self._byte_col_to_char_col(ast_span[2], ast_span[3], default=1_000_000))
            node_tokens = [
                (tok.tok_type, tok.tok_string)
                for tok in self._tokens
                if span_start <= (tok.start_line, tok.start_col) and (tok.end_line, tok.end_col) <= span_end
            ]
            if node_tokens:
                return tuple(node_tokens)

        line_tokens = [(tok.tok_type, tok.tok_string) for tok in self._tokens_by_line.get(line, ())]
        if line_tokens:
            return tuple(line_tokens)

        if 1 <= line <= len(self._lines):
            return ((tokenize.STRING, self._lines[line - 1].strip()),)
        return ()

    def _find_simple_statement(
        self,
        line: int,
        column: int,
        *,
        has_explicit_col: bool = False,
    ) -> _StatementSpan | None:
        covering = [span for span in self._simple_stmts if span.start_line <= line <= span.end_line]
        if not covering:
            return None
        if has_explicit_col:
            col_matches = [
                span
                for span in covering
                if (span.start_line, span.start_col) <= (line, column) <= (span.end_line, span.end_col)
            ]
            if len(col_matches) == 1:
                return col_matches[0]
        if len(covering) == 1:
            return covering[0]
        return None


def _normalize_severity(raw: Any) -> SeverityLevel | None:
    if not isinstance(raw, str):
        return None
    return _SEVERITY_MAP.get(raw.strip().lower())


def _analyze_python_side(
    code: str,
    rel_path: str,
    analyzer: PythonAnalyzer,
) -> tuple[list[_NormalizedRawFinding] | None, FileIssue | None]:
    """Run raw python-core-v1 analysis on one file version and attach in-memory content keys."""
    outcome = analyzer.analyze_detailed(code, Path(rel_path))
    if outcome.issue is not None:
        return None, outcome.issue

    try:
        fingerprinter = _ContentFingerprinter(code)
    except (SyntaxError, ValueError, tokenize.TokenError, IndentationError):
        return None, "parse_error"

    normalized: list[_NormalizedRawFinding] = []
    for idx, finding in enumerate(outcome.findings):
        rule_id = finding.get("rule_id")
        if not isinstance(rule_id, str) or not rule_id.strip():
            return None, "analysis_error"

        severity = _normalize_severity(finding.get("severity"))
        if severity is None:
            return None, "analysis_error"

        raw_line = finding.get("line")
        if not isinstance(raw_line, int) or isinstance(raw_line, bool) or raw_line < 1:
            return None, "analysis_error"

        raw_col = finding.get("column", 0)
        column = raw_col if isinstance(raw_col, int) and not isinstance(raw_col, bool) and raw_col > 0 else 0
        ast_span = outcome.finding_ast_spans[idx] if idx < len(outcome.finding_ast_spans) else None
        sort_col = ast_span[1] if (ast_span is not None and ast_span[0] == raw_line) else column

        key = fingerprinter.key_for_location(raw_line, column, ast_span=ast_span)
        normalized.append(
            _NormalizedRawFinding(
                rule_id=rule_id,
                severity=severity,
                line=raw_line,
                sort_col=sort_col,
                content_key=key,
                order=idx,
            )
        )

    return normalized, None


def _diff_file_findings(
    rel_path: str,
    before: Sequence[_NormalizedRawFinding],
    after: Sequence[_NormalizedRawFinding],
) -> list[dict[str, Any]]:
    """Pair same-path, same-rule, same-content findings 1-to-1 in ascending line order."""
    before_groups: dict[tuple[str, TokenKey], list[_NormalizedRawFinding]] = defaultdict(list)
    after_groups: dict[tuple[str, TokenKey], list[_NormalizedRawFinding]] = defaultdict(list)

    for item in before:
        before_groups[(item.rule_id, item.content_key)].append(item)
    for item in after:
        after_groups[(item.rule_id, item.content_key)].append(item)

    results: list[dict[str, Any]] = []
    all_keys = set(before_groups.keys()) | set(after_groups.keys())
    for key in all_keys:
        left_items = sorted(before_groups.get(key, ()), key=lambda f: (f.line, f.sort_col, f.order))
        right_items = sorted(after_groups.get(key, ()), key=lambda f: (f.line, f.sort_col, f.order))
        paired = min(len(left_items), len(right_items))

        for idx in range(paired):
            results.append(
                {
                    "path": rel_path,
                    "rule_id": right_items[idx].rule_id,
                    "severity": right_items[idx].severity,
                    "state": "existing",
                    "before_line": left_items[idx].line,
                    "after_line": right_items[idx].line,
                }
            )
        for item in left_items[paired:]:
            results.append(
                {
                    "path": rel_path,
                    "rule_id": item.rule_id,
                    "severity": item.severity,
                    "state": "no_longer_detected",
                    "before_line": item.line,
                    "after_line": None,
                }
            )
        for item in right_items[paired:]:
            results.append(
                {
                    "path": rel_path,
                    "rule_id": item.rule_id,
                    "severity": item.severity,
                    "state": "new",
                    "before_line": None,
                    "after_line": item.line,
                }
            )

    return results


def _finding_sort_key(finding: dict[str, Any]) -> tuple[str, int, int, int, str, int, str]:
    after_line = finding["after_line"]
    before_line = finding["before_line"]
    primary_line = after_line if isinstance(after_line, int) else int(before_line or 0)
    has_after_rank = 0 if isinstance(after_line, int) else 1
    before_rank = int(before_line or 0)
    return (
        str(finding["path"]),
        primary_line,
        has_after_rank,
        before_rank,
        str(finding["rule_id"]),
        _STATE_SORT_ORDER.get(str(finding["state"]), 99),
        str(finding["severity"]),
    )


def _zero_summary() -> dict[str, int]:
    return {
        "changed_files": 0,
        "compared_files": 0,
        "skipped_files": 0,
        "error_files": 0,
        "new": 0,
        "existing": 0,
        "no_longer_detected": 0,
    }


def _failed_result(error: ErrorCode) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "profile": PROFILE_NAME,
        "status": "failed",
        "base_commit": None,
        "error": error,
        "summary": _zero_summary(),
        "files": [],
        "findings": [],
    }


def _read_and_decode_left(repo_root: Path, entry: GitChangeEntry) -> tuple[str | None, FileIssue | None]:
    if entry.change == "added":
        return None, None
    if entry.base_mode not in REGULAR_FILE_MODES or entry.base_oid is None:
        return None, "unsupported_file"
    try:
        raw = read_base_blob(repo_root, entry.base_oid)
    except FileReadError:
        return None, "read_error"
    try:
        return decode_utf8_source(raw), None
    except FileEncodingError:
        return None, "encoding_error"


def _read_and_decode_right(repo_root: Path, entry: GitChangeEntry) -> tuple[str | None, FileIssue | None]:
    if entry.change == "deleted":
        try:
            verify_deleted_path_ancestors(repo_root, entry.path)
        except UnsupportedFileError:
            return None, "unsupported_file"
        except FileReadError:
            return None, "read_error"
        return None, None
    if entry.worktree_mode is not None and entry.worktree_mode not in REGULAR_FILE_MODES:
        return None, "unsupported_file"
    try:
        raw = read_worktree_regular_file(repo_root, entry.path)
    except UnsupportedFileError:
        return None, "unsupported_file"
    except FileReadError:
        return None, "read_error"
    try:
        return decode_utf8_source(raw), None
    except FileEncodingError:
        return None, "encoding_error"


def _create_python_core_analyzer() -> PythonAnalyzer:
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message=r".*Language\(path, name\) is deprecated.*",
            category=FutureWarning,
        )
        rules = get_default_rules_for_language("python", include_dsl=False)
        return PythonAnalyzer(rules)


def scan_changes(repo: str | Path = ".", base: str = "HEAD") -> dict[str, Any]:
    """Compare a Git base commit against the current working tree using python-core-v1.

    Returns a dictionary strictly conforming to ``scan_changes.v1.schema.json``.
    Never mutates the repository, loads project config/.env, runs target code, or calls models.
    """
    try:
        try:
            snapshot = collect_git_changes(repo, base)
        except GitCollectionError as exc:
            return _failed_result(exc.code)

        if not snapshot.entries:
            return {
                "schema_version": SCHEMA_VERSION,
                "tool": TOOL_NAME,
                "profile": PROFILE_NAME,
                "status": "no_changes",
                "base_commit": snapshot.base_commit,
                "error": None,
                "summary": _zero_summary(),
                "files": [],
                "findings": [],
            }

        analyzer: PythonAnalyzer | None = None
        file_records: list[dict[str, Any]] = []
        all_findings: list[dict[str, Any]] = []

        for entry in snapshot.entries:
            if not is_python_path(entry.path):
                file_records.append({"path": entry.path, "change": entry.change, "issue": "out_of_scope"})
                continue

            left_code, left_read_issue = _read_and_decode_left(snapshot.repo_root, entry)
            if left_read_issue is not None:
                file_records.append({"path": entry.path, "change": entry.change, "issue": left_read_issue})
                continue

            right_code, right_read_issue = _read_and_decode_right(snapshot.repo_root, entry)
            if right_read_issue is not None:
                file_records.append({"path": entry.path, "change": entry.change, "issue": right_read_issue})
                continue

            if analyzer is None:
                analyzer = _create_python_core_analyzer()

            before_findings: list[_NormalizedRawFinding] = []
            if left_code is not None:
                parsed_before, before_issue = _analyze_python_side(left_code, entry.path, analyzer)
                if before_issue is not None or parsed_before is None:
                    file_records.append(
                        {"path": entry.path, "change": entry.change, "issue": before_issue or "analysis_error"}
                    )
                    continue
                before_findings = parsed_before

            after_findings: list[_NormalizedRawFinding] = []
            if right_code is not None:
                parsed_after, after_issue = _analyze_python_side(right_code, entry.path, analyzer)
                if after_issue is not None or parsed_after is None:
                    file_records.append(
                        {"path": entry.path, "change": entry.change, "issue": after_issue or "analysis_error"}
                    )
                    continue
                after_findings = parsed_after

            file_records.append({"path": entry.path, "change": entry.change, "issue": None})
            all_findings.extend(_diff_file_findings(entry.path, before_findings, after_findings))

        file_records.sort(key=lambda item: str(item["path"]))
        all_findings.sort(key=_finding_sort_key)

        compared_files = sum(1 for item in file_records if item["issue"] is None)
        skipped_files = sum(1 for item in file_records if item["issue"] == "out_of_scope")
        error_files = sum(1 for item in file_records if item["issue"] not in (None, "out_of_scope"))

        summary = {
            "changed_files": len(file_records),
            "compared_files": compared_files,
            "skipped_files": skipped_files,
            "error_files": error_files,
            "new": sum(1 for item in all_findings if item["state"] == "new"),
            "existing": sum(1 for item in all_findings if item["state"] == "existing"),
            "no_longer_detected": sum(1 for item in all_findings if item["state"] == "no_longer_detected"),
        }

        status: StatusCode
        if error_files > 0:
            status = "partial"
        elif compared_files > 0:
            status = "complete"
        else:
            status = "out_of_scope"

        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "profile": PROFILE_NAME,
            "status": status,
            "base_commit": snapshot.base_commit,
            "error": None,
            "summary": summary,
            "files": file_records,
            "findings": all_findings,
        }
    except (
        OSError,
        RuntimeError,
        ValueError,
        TypeError,
        LookupError,
        ArithmeticError,
        AttributeError,
        AssertionError,
        RecursionError,
    ):
        return _failed_result("internal_error")


def exit_code_for_result(result: dict[str, Any]) -> int:
    """Return process exit code for a scan_changes result (0 for normal completion, 2 for partial/failed)."""
    return 2 if result.get("status") in {"partial", "failed"} else 0


__all__ = [
    "ErrorCode",
    "FileIssue",
    "FindingState",
    "PROFILE_NAME",
    "SCHEMA_VERSION",
    "SeverityLevel",
    "StatusCode",
    "TOOL_NAME",
    "exit_code_for_result",
    "scan_changes",
]
