"""
analysis_context.py - 分析上下文对象（阶段二增强版）

统一为所有规则提供：
- 当前文件路径 / 语言 / 框架等元信息
- 符号表、数据流图等可扩展分析状态
- 数据流追踪器（用于污点分析）
- Sanitizer 感知查询
- 一个集中存放扫描结果的 findings 列表（内部为 Finding Pydantic 模型）
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

from .encoding_utils import byte_col_to_utf16_col, split_source_lines

if TYPE_CHECKING:
    from src.core.models import Finding

    from .dataflow_tracker import DataFlowTracker


def make_related_location(
    file_path: str,
    start_line: int,
    end_line: int | None = None,
    message: str = "",
    start_character: int = 0,
    end_character: int = 999,
) -> dict[str, Any]:
    """
    构建 TDD 7.1 规定的 related_locations 中单条 Location 字典。

    LSP 转换层会将其映射为 DiagnosticRelatedInformation。
    """
    return {
        "file_path": file_path,
        "start_line": start_line,
        "end_line": end_line if end_line is not None else start_line,
        "start_character": start_character,
        "end_character": end_character,
        "message": message,
    }


def tree_sitter_node_to_range(node: Any, source: str | None = None) -> dict[str, Any]:
    """
    从 Tree-sitter 节点提取 TDD 7.1 规定的精确定位字段（LSP UTF-16 列号约定）。

    用于 Finding 的 start_line / start_character / end_line / end_character，
    IDE 可据此做字符级高亮。Tree-sitter 的 point[1] 是行内 UTF-8 字节列；
    若传入 ``source`` 则立即换算为 LSP UTF-16 列号，否则附加内部标记由
    ``AnalysisContext.add_finding`` 使用上下文源码统一换算。

    Returns:
        含 start_line(1-based), start_character(0-based UTF-16), end_line(1-based),
        end_character(0-based UTF-16) 的字典；若节点无 start_point/end_point 则返回空字典。
    """
    if node is None:
        return {}
    start = getattr(node, "start_point", None)
    end = getattr(node, "end_point", None)
    if start is None or end is None:
        return {}
    start_line = start[0] + 1
    end_line = end[0] + 1
    start_col = start[1]
    end_col = end[1]
    if source is not None:
        lines = split_source_lines(source)
        if 1 <= start_line <= len(lines):
            start_col = byte_col_to_utf16_col(lines[start_line - 1], start_col)
        if 1 <= end_line <= len(lines):
            end_col = byte_col_to_utf16_col(lines[end_line - 1], end_col)
        return {
            "start_line": start_line,
            "start_character": start_col,
            "end_line": end_line,
            "end_character": end_col,
        }
    return {
        "start_line": start_line,
        "start_character": start_col,
        "end_line": end_line,
        "end_character": end_col,
        "_column_encoding": "utf8_byte",
    }


@dataclass
class AnalysisContext:
    """
    分析上下文（阶段二增强版）。

    说明：
    - 这是"规则引擎"和"具体规则"之间的共享状态容器。
    - 所有规则都通过它来：
      - 读取基本信息（file_path, language, framework 等）
      - 读取/写入分析结构（symbol_table, dataflow_graph 等）
      - 使用数据流追踪器进行污点分析
      - 查询变量是否经过 Sanitizer 净化
      - 追加新的漏洞发现（findings）
    """

    file_path: Path
    language: str

    # 技术栈 / 框架等高层信息（例如 "django" / "express" / "spring-boot"）
    framework: str | None = None

    # 预留：符号表、数据流图等将来做污点分析时会用到
    symbol_table: dict[str, Any] = field(default_factory=dict)
    dataflow_graph: Any = None

    # 数据流追踪器（用于污点分析 + Sanitizer 感知）
    dataflow_tracker: DataFlowTracker | None = None

    # 污点图（2.1 统一污点系统：优先于 dataflow_tracker，规则通过本图查询）
    taint_graph: Any = None

    # 当前文件中已发现的问题列表（内部存储 Finding 模型）
    _findings: list[Any] = field(default_factory=list, repr=False)

    # 去重键集合：防止同一 (rule_id, line, type) 重复报告（默认旧语义）
    _seen_keys: set[tuple[str, int, str]] = field(default_factory=set, repr=False)

    # 可选按位置去重（仅由 P1 analyze_detailed / 修复验证启用）：保留同行不同语句/节点位置的独立命中，
    # 仍抑制同一位置的重复上报。默认 False，完全保持旧入口语义。
    _position_aware_dedup: bool = field(default=False, repr=False)
    _current_node_span: tuple[int, int, int, int | None] | None = field(default=None, repr=False)
    _current_finding_span: tuple[int, int, int, int] | None = field(default=None, repr=False)
    _seen_position_keys: set[tuple[str, int, str, tuple[int, int, int, int | None] | None]] = field(
        default_factory=set, repr=False
    )

    # 其他可扩展的上下文信息
    extras: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """初始化后处理：自动创建数据流追踪器。"""
        if self.dataflow_tracker is None:
            from .dataflow_tracker import DataFlowTracker

            self.dataflow_tracker = DataFlowTracker(language=self.language)

    # ──────────────────────────────────────────────
    # Finding 管理
    # ──────────────────────────────────────────────

    @property
    def findings(self) -> list[dict[str, Any]]:
        """
        返回 findings 的 dict 列表（向后兼容）。

        内部存储为 Finding Pydantic 模型，此处转换为 legacy dict 供下游消费。
        """

        result: list[dict[str, Any]] = []
        for f in self._findings:
            if isinstance(f, dict):
                result.append(f)
            elif hasattr(f, "to_legacy_dict"):
                d = f.to_legacy_dict()
                d.setdefault("file", str(self.file_path))
                d.setdefault("language", self.language)
                result.append(d)
            else:
                result.append(f)
        return result

    def _resolve_dedup_position(
        self,
        line: int,
        column: int,
        explicit_span: tuple[int, int, int, int | None] | None = None,
    ) -> tuple[int, int, int, int | None] | None:
        """Resolve local in-memory node/statement position for position-aware deduplication."""
        if explicit_span is not None:
            return explicit_span
        span = self._current_node_span
        if span is not None and span[0] <= line <= span[2]:
            return span
        if column > 0:
            return (line, column, line, None)
        return None

    def _is_duplicate_finding(
        self,
        rule_id: str,
        line: int,
        vuln_type: str,
        column: int,
        explicit_span: tuple[int, int, int, int | None] | None = None,
    ) -> bool:
        """Check and record deduplication key according to active deduplication mode."""
        if not rule_id:
            return False
        if self._position_aware_dedup:
            pos_key = (rule_id, line, vuln_type, self._resolve_dedup_position(line, column, explicit_span))
            if pos_key in self._seen_position_keys:
                return True
            self._seen_position_keys.add(pos_key)
            return False
        dedup_key = (rule_id, line, vuln_type)
        if dedup_key in self._seen_keys:
            return True
        self._seen_keys.add(dedup_key)
        return False

    def add_finding(self, finding: dict[str, Any] | Finding) -> None:
        """
        向上下文中追加一条扫描结果。

        接受 dict 或 Finding 模型，内部统一存储为 Finding。
        默认按 (rule_id, line, type) 去重；启用 _position_aware_dedup 时按
        (rule_id, line, type, node_span) 去重以保留同行不同位置的独立命中。
        """
        from src.core.models import Finding

        if isinstance(finding, dict):
            rule_id = str(finding.get("rule_id", "") or "")
            raw_line = finding.get("line", 0)
            line = int(raw_line) if isinstance(raw_line, int) and not isinstance(raw_line, bool) else 0
            vuln_type = str(finding.get("type", "") or "")
            raw_col = finding.get("column", 0)
            column = int(raw_col) if isinstance(raw_col, int) and not isinstance(raw_col, bool) else 0

            finding = finding.copy()
            col_encoding = finding.pop("_column_encoding", None)
            if col_encoding == "utf8_byte":
                source_text = self.extras.get("source")
                if isinstance(source_text, str):
                    source_lines = split_source_lines(source_text)
                    s_line = finding.get("start_line")
                    s_char = finding.get("start_character")
                    if isinstance(s_line, int) and isinstance(s_char, int) and 1 <= s_line <= len(source_lines):
                        finding["start_character"] = byte_col_to_utf16_col(source_lines[s_line - 1], s_char)
                    e_line = finding.get("end_line")
                    e_char = finding.get("end_character")
                    if isinstance(e_line, int) and isinstance(e_char, int) and 1 <= e_line <= len(source_lines):
                        finding["end_character"] = byte_col_to_utf16_col(source_lines[e_line - 1], e_char)

            sl = finding.get("start_line")
            sc = finding.get("start_character")
            el = finding.get("end_line")
            ec = finding.get("end_character")
            has_complete_span = (
                isinstance(sl, int) and isinstance(sc, int) and isinstance(el, int) and isinstance(ec, int)
            )
            if self._position_aware_dedup and not has_complete_span and self._current_finding_span is not None:
                fs_line, fs_byte_col, fe_line, fe_byte_col = self._current_finding_span
                if line == 0 or fs_line == line:
                    source_text = self.extras.get("source")
                    if isinstance(source_text, str):
                        source_lines = split_source_lines(
                            source_text,
                            normalize_cr=(self.language == "python"),
                        )
                        s_utf16 = (
                            byte_col_to_utf16_col(source_lines[fs_line - 1], fs_byte_col)
                            if 1 <= fs_line <= len(source_lines)
                            else fs_byte_col
                        )
                        e_utf16 = (
                            byte_col_to_utf16_col(source_lines[fe_line - 1], fe_byte_col)
                            if 1 <= fe_line <= len(source_lines)
                            else fe_byte_col
                        )
                    else:
                        s_utf16 = fs_byte_col
                        e_utf16 = fe_byte_col
                    finding["start_line"] = fs_line
                    finding["start_character"] = s_utf16
                    finding["end_line"] = fe_line
                    finding["end_character"] = e_utf16
                    sl, sc, el, ec = fs_line, s_utf16, fe_line, e_utf16

            explicit_span: tuple[int, int, int, int | None] | None = None
            if isinstance(sl, int) and isinstance(sc, int) and isinstance(el, int):
                explicit_span = (sl, sc, el, ec if isinstance(ec, int) else None)
            if self._is_duplicate_finding(rule_id, line, vuln_type, column, explicit_span):
                return

            finding.setdefault("file", str(self.file_path))
            finding.setdefault("file_path", str(self.file_path))
            finding.setdefault("language", self.language)
            self._findings.append(Finding.from_legacy_dict(finding))
        elif hasattr(finding, "model_dump"):
            rule_id = getattr(finding, "rule_id", "") or ""
            line = getattr(finding, "line", 0) or 0
            vuln_type = getattr(finding, "type", "") or getattr(finding, "vuln_type", "") or ""
            column = getattr(finding, "column", 0) or 0
            explicit_span_model: tuple[int, int, int, int | None] | None = None
            sl_m = getattr(finding, "start_line", None)
            sc_m = getattr(finding, "start_character", None)
            el_m = getattr(finding, "end_line", None)
            ec_m = getattr(finding, "end_character", None)
            if isinstance(sl_m, int) and isinstance(sc_m, int) and isinstance(el_m, int):
                explicit_span_model = (sl_m, sc_m, el_m, ec_m if isinstance(ec_m, int) else None)
            if self._is_duplicate_finding(rule_id, line, vuln_type, column, explicit_span_model):
                return
            self._findings.append(finding)
        else:
            raise TypeError("finding 必须是 dict 或 Finding 模型")

    # ──────────────────────────────────────────────
    # 污点查询便捷方法
    # ──────────────────────────────────────────────

    def is_var_tainted(self, var_name: str) -> bool:
        """检查变量是否被污染（且未经净化）。优先查 taint_graph，否则 dataflow_tracker。"""
        if self.taint_graph is not None:
            return cast(bool, self.taint_graph.is_var_tainted(var_name, str(self.file_path)))
        if self.dataflow_tracker:
            return cast(bool, self.dataflow_tracker.is_tainted(var_name))
        return False

    def is_var_sanitized(self, var_name: str) -> bool:
        """检查变量是否经过 Sanitizer 净化。优先查 taint_graph。"""
        if self.taint_graph is not None:
            return cast(bool, self.taint_graph.is_var_sanitized(var_name))
        if self.dataflow_tracker:
            return cast(bool, self.dataflow_tracker.is_sanitized(var_name))
        return False

    def get_sanitizer_name(self, var_name: str) -> str | None:
        """获取变量经过的净化器名称（如 ``"parseInt"``）。优先查 taint_graph。"""
        if self.taint_graph is not None:
            return cast(str | None, self.taint_graph.get_sanitizer_name(var_name))
        if self.dataflow_tracker:
            return cast(str | None, self.dataflow_tracker.get_sanitizer_name(var_name))
        return None

    def has_tracked_var(self, var_name: str) -> bool:
        """变量是否已被追踪。优先查 taint_graph，否则 dataflow_tracker。"""
        if self.taint_graph is not None:
            return cast(bool, self.taint_graph.has_tracked_var(var_name, str(self.file_path)))
        if self.dataflow_tracker:
            return cast(bool, self.dataflow_tracker.has_tracked_var(var_name))
        return False

    def get_taint_source(self, var_name: str) -> Any | None:
        """
        获取变量的污点来源信息（规则层兼容）。
        返回具有 .source_expr / .source_type / .line 的对象，无则 None。
        """
        if self.taint_graph is not None:
            info = self.taint_graph.get_taint_source_info(var_name, str(self.file_path))
            return SimpleNamespace(**info) if info else None
        if self.dataflow_tracker:
            return self.dataflow_tracker.get_taint_source(var_name)
        return None

    # ──────────────────────────────────────────────
    # 追踪便捷方法
    # ──────────────────────────────────────────────

    def track_assignment(self, var_name: str, value_expr: str, line: int) -> None:
        """追踪变量赋值。"""
        if self.dataflow_tracker:
            self.dataflow_tracker.track_assignment(var_name, value_expr, line)
