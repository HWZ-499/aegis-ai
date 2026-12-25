"""
python_analyzer.py - Python 专用分析器（统一污点系统版）

说明：
- 负责：
  - 构建 AnalysisContext；
  - 通过 TaintAnalyzer 构建统一污点图（taint_graph）；
  - 解析 Python stdlib AST；
  - 统一遍历 AST 节点并把节点交给各个 SecurityRule；
  - 在遍历前后调用规则的 before_file/after_file。
- 与 JavaScriptAnalyzer 对齐：先运行 TaintAnalyzer 填充 taint_graph，
  规则层统一通过 context.taint_graph 查询污点状态，不再依赖 DataFlowTracker。
"""

from __future__ import annotations

import ast
import logging
import warnings
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from ..base import AnalysisContext, SecurityRule
from ..tree_sitter_runtime import get_thread_parser
from .runtime import log_analysis_degradation

logger = logging.getLogger(__name__)

PythonAnalysisIssue = Literal["parse_error", "analysis_error"]


@dataclass(frozen=True)
class PythonAnalysisResult:
    """Explicit result of raw Python analysis, distinguishing empty findings from parse/analysis failures."""

    findings: list[dict[str, Any]]
    issue: PythonAnalysisIssue | None = None
    finding_ast_spans: tuple[tuple[int, int, int, int | None] | None, ...] = field(default=())


# Tree-sitter 导入（Python 分析器也需要它来运行 TaintAnalyzer）
try:
    from tree_sitter import Parser

    _TREE_SITTER_AVAILABLE = True
except ImportError:
    _TREE_SITTER_AVAILABLE = False


class PythonAnalyzer:
    """
    Python 代码分析入口。
    """

    def __init__(self, rules: Iterable[SecurityRule]) -> None:
        # 只保留支持 python 的规则
        self.rules: list[SecurityRule] = [r for r in rules if r.supports("python") or not r.languages]

        # 初始化 Tree-sitter parser（用于 TaintAnalyzer）
        self._ts_parser: Parser | None = None
        if _TREE_SITTER_AVAILABLE:
            self._ts_parser = get_thread_parser("python")

    def analyze(self, code: str, file_path: Path) -> list[dict]:
        """
        对单个 Python 文件执行分析。

        Args:
            code: Python 源代码字符串
            file_path: 文件路径

        Returns:
            findings 列表
        """
        # 1. 构建上下文
        context = AnalysisContext(
            file_path=file_path,
            language="python",
        )
        # 将源码放入 extras，方便行级/混合规则使用
        context.extras["source"] = code

        # 2. 构建统一污点图（与 JavaScriptAnalyzer 对齐）
        #    TaintAnalyzer 基于 Tree-sitter AST，同时支持 Python
        #    填充后规则层通过 context.taint_graph 查询，不再依赖 DataFlowTracker
        if self._ts_parser:
            try:
                from ..taint import TaintAnalyzer

                taint_analyzer = TaintAnalyzer(language="python", initialize_parser=False)
                ts_tree = self._ts_parser.parse(bytes(code, "utf8"))
                taint_analyzer.analyze_tree(ts_tree.root_node, str(file_path), code)
                context.taint_graph = taint_analyzer.get_graph()
                # 统一污点系统：Python 也只使用 taint_graph，废弃 DataFlowTracker
                context.dataflow_tracker = None
            except (ImportError, RuntimeError, ValueError) as e:
                log_analysis_degradation(
                    logger,
                    language="python",
                    stage="taint",
                    file_path=file_path,
                    error=e,
                )
                context.taint_graph = None

        # 3. 解析 Python stdlib AST（规则层使用）
        try:
            stdlib_tree = ast.parse(code)
        except SyntaxError as e:
            log_analysis_degradation(
                logger,
                language="python",
                stage="parse",
                file_path=file_path,
                error=e,
            )
            # 代码语法错误时直接返回空结果，宽容处理
            return []

        # 4. before_file 钩子
        for rule in self.rules:
            rule.before_file(context)

        # 5. 统一遍历 AST 节点
        for node in ast.walk(stdlib_tree):
            for rule in self.rules:
                # 规则内部自行判断关心哪些节点
                rule.visit(node, context)

        # 6. after_file 钩子（适合行级规则或需要全局视角的规则）
        for rule in self.rules:
            rule.after_file(context)

        return context.findings

    def analyze_detailed(
        self,
        code: str,
        file_path: Path,
        *,
        require_taint: bool = True,
    ) -> PythonAnalysisResult:
        """
        Execute raw Python analysis without suppression filtering, returning explicit parse/analysis status.

        Syntax failures, unavailable/failing taint analysis, or rule exceptions are surfaced via ``issue``
        rather than silently downgraded to an empty findings list.
        """
        normalized_code = code.replace("\r\n", "\n").replace("\r", "\n")

        # 1. Parse Python stdlib AST first so syntax errors are always classified accurately.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                stdlib_tree = ast.parse(normalized_code)
        except (SyntaxError, ValueError):
            return PythonAnalysisResult(findings=[], issue="parse_error")

        # 2. Build analysis context.
        context = AnalysisContext(
            file_path=file_path,
            language="python",
        )
        context.extras["source"] = normalized_code

        # 3. Build unified taint graph via Tree-sitter; never silently ignore parse errors or degradation.
        if self._ts_parser is None:
            if require_taint:
                return PythonAnalysisResult(findings=[], issue="analysis_error")
        else:
            try:
                from ..taint import TaintAnalyzer

                ts_tree = self._ts_parser.parse(normalized_code.encode("utf-8"))
                root_node = getattr(ts_tree, "root_node", None) if ts_tree is not None else None
                if (
                    root_node is None
                    or getattr(root_node, "has_error", False)
                    or getattr(root_node, "is_missing", False)
                ):
                    return PythonAnalysisResult(findings=[], issue="analysis_error")

                taint_analyzer = TaintAnalyzer(language="python", initialize_parser=False)
                taint_analyzer.analyze_tree(root_node, str(file_path), normalized_code, strict=True)
                graph = taint_analyzer.get_graph()
                graph._strict_errors = True
                context.taint_graph = graph
                context.dataflow_tracker = None
            except (
                ImportError,
                RuntimeError,
                ValueError,
                TypeError,
                AttributeError,
                LookupError,
                OSError,
                RecursionError,
            ):
                return PythonAnalysisResult(findings=[], issue="analysis_error")

        # 4. Run rules; capture AST node spans per finding and convert any rule failure into analysis_error.
        finding_spans: list[tuple[int, int, int, int | None] | None] = []
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                for rule in self.rules:
                    prev_count = len(context._findings)
                    rule.before_file(context)
                    finding_spans.extend([None] * (len(context._findings) - prev_count))
                for node in ast.walk(stdlib_tree):
                    node_lineno = getattr(node, "lineno", None)
                    node_col = getattr(node, "col_offset", None)
                    node_end_lineno = getattr(node, "end_lineno", None) or node_lineno
                    node_end_col = getattr(node, "end_col_offset", None)
                    node_span: tuple[int, int, int, int | None] | None = (
                        (
                            int(node_lineno),
                            int(node_col),
                            int(node_end_lineno),
                            int(node_end_col) if node_end_col is not None else None,
                        )
                        if node_lineno is not None and node_col is not None and node_end_lineno is not None
                        else None
                    )
                    for rule in self.rules:
                        prev_count = len(context._findings)
                        rule.visit(node, context)
                        added = len(context._findings) - prev_count
                        if added > 0:
                            finding_spans.extend([node_span] * added)
                for rule in self.rules:
                    prev_count = len(context._findings)
                    rule.after_file(context)
                    finding_spans.extend([None] * (len(context._findings) - prev_count))
        except (
            RuntimeError,
            ValueError,
            TypeError,
            AttributeError,
            LookupError,
            ArithmeticError,
            AssertionError,
            OSError,
            RecursionError,
        ):
            return PythonAnalysisResult(findings=[], issue="analysis_error")

        return PythonAnalysisResult(
            findings=context.findings,
            issue=None,
            finding_ast_spans=tuple(finding_spans),
        )


__all__ = ["PythonAnalysisIssue", "PythonAnalysisResult", "PythonAnalyzer"]
