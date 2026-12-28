"""
server.py - Aegis AI Language Server Protocol 实现

基于 pygls 框架，监听 textDocument/didOpen、didSave、didChange 事件，
调用 rule_engine 对打开/保存/编辑的文件执行安全扫描，并将 finding 转换为
LSP Diagnostic 发布到客户端（VSCode / Cursor）。通信方式: stdio。

TDD 对齐：
- 7.2 主诊断支持字符级 range，related_locations 映射为 Diagnostic.relatedInformation
- 7.3 发布前校验文档 version，避免脏数据
- M1 Code Action：对 Aegis 诊断提供「查看修复建议」与可选「插入建议注释」
- M2 didChange + debounce：输入时防抖后更新诊断；同一 URI 仅保留最新一次待执行任务
"""

from __future__ import annotations

import concurrent.futures
import fnmatch
import logging
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote, unquote, urlparse

if TYPE_CHECKING:
    from ..analysis.taint.cross_file_analyzer import CrossFileAnalyzer

from lsprotocol import types as lsp
from pygls.lsp.server import LanguageServer

from ..analysis.dependency_tracker import DependencyTracker
from ..analysis.incremental_analyzer import IncrementalAnalyzer
from ..analysis.languages import EXTENSION_LANGUAGE_MAP as SHARED_EXTENSION_LANGUAGE_MAP
from ..core.file_metadata import get_file_size
from ..scanner.baseline import Baseline, BaselineLoadError
from ..scanner.fix_validator import validate_applicable_fix
from ..scanner.local_fix import is_cpp_context
from ..scanner.project_scanner import ProjectScanner
from ..scanner.rag_enhancer import BUILTIN_REMEDIATION
from ..scanner.smart_remediation import generate_smart_remediation

# A：AI 修复建议（可选），与 CLI 共享 AIAnalyzer 实现
try:
    from ..scanner.ai_analyzer import AIAnalyzer, build_local_fix_analysis

    AI_ANALYZER_AVAILABLE = True
except ImportError:
    AI_ANALYZER_AVAILABLE = False
    AIAnalyzer = None  # type: ignore[misc,assignment]
    build_local_fix_analysis = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

# P1-1 / WP1：扫描未完成（超时或异常）时向客户端发送通知
NOTIFICATION_SCAN_ERROR = "aegis/scanError"
NOTIFICATION_SCAN_INCOMPLETE = "aegis/scanIncomplete"


class ScanError(Exception):
    """扫描过程发生异常时抛出，供 _validate_document 捕获并通知客户端。"""

    reason: str = "error"
    status: str = "failed"


class ScanTimeoutError(ScanError):
    """单文件扫描超过时限时抛出，禁止静默返回空诊断或写入缓存。"""

    reason: str = "timeout"
    status: str = "timeout"


# ---------------------------------------------------------------------------
# 常量 & 映射
# ---------------------------------------------------------------------------

#: 文件扩展名 -> 分析语言
EXTENSION_LANGUAGE_MAP: dict[str, str] = dict(SHARED_EXTENSION_LANGUAGE_MAP)

#: Scanner severity -> LSP DiagnosticSeverity
SEVERITY_MAP: dict[str, lsp.DiagnosticSeverity] = {
    "Critical": lsp.DiagnosticSeverity.Error,
    "critical": lsp.DiagnosticSeverity.Error,
    "High": lsp.DiagnosticSeverity.Error,
    "high": lsp.DiagnosticSeverity.Error,
    "Medium": lsp.DiagnosticSeverity.Warning,
    "medium": lsp.DiagnosticSeverity.Warning,
    "Low": lsp.DiagnosticSeverity.Information,
    "low": lsp.DiagnosticSeverity.Information,
    "Info": lsp.DiagnosticSeverity.Hint,
    "info": lsp.DiagnosticSeverity.Hint,
}

# M2：didChange 防抖（秒）；同一 URI 仅保留最新一次待执行验证
DEBOUNCE_SECONDS: float = 0.4

# P1-3 / WP1：单文件扫描超时（秒）；超时则保留过期诊断、不写缓存并通知扩展
SCAN_TIMEOUT_SECONDS: float = 30.0
# P1-3：单文件大小上限（字节）；超过则跳过
MAX_FILE_SIZE_BYTES: int = 2 * 1024 * 1024  # 2 MB
_pending_validation: dict[str, threading.Timer] = {}
_pending_lock: threading.Lock = threading.Lock()
_workspace_scan_lock: threading.Lock = threading.Lock()

# O3: 每个 URI 的 findings 缓存，用于 aegis/getTaintPath 等后续查询
_findings_cache: dict[str, list[dict]] = {}
# WP1: 每个 URI 上一次完整扫描发布的 diagnostics，供超时/失败时保留并标记 stale
_published_diagnostics_cache: dict[str, list[lsp.Diagnostic]] = {}

# O5: 增量分析器实例和依赖追踪器实例
_incremental_analyzer = IncrementalAnalyzer()
_dependency_tracker = DependencyTracker()


# ---------------------------------------------------------------------------
# 跨文件分析工作区上下文
# ---------------------------------------------------------------------------


class WorkspaceContext:
    """
    工作区级别的跨文件分析上下文。

    在后台线程中构建 import graph 和依赖关系，
    为 ``scan_document`` 提供跨文件污点信息。
    """

    def __init__(self) -> None:
        self._analyzer: CrossFileAnalyzer | None = None
        self._project_path: str | None = None
        self._building: bool = False
        self._lock = threading.Lock()
        self._init_options: dict[str, Any] = {}

    def configure(self, init_options: dict[str, Any]) -> None:
        """存储客户端传入的初始化配置。"""
        self._init_options = init_options or {}

    def set_project_path(self, project_path: str) -> None:
        """记录 workspace root，供 LSP 扫描、baseline 和规则目录约束复用。"""
        with self._lock:
            self._project_path = str(Path(project_path).resolve())

    @property
    def disabled_rules(self) -> list[str]:
        return cast(list[str], self._init_options.get("disabled_rules", []))

    @property
    def severity_minimum(self) -> str:
        return cast(str, self._init_options.get("severity_minimum", "Low"))

    @property
    def scan_on_save(self) -> bool:
        return cast(bool, self._init_options.get("scan_on_save", True))

    @property
    def scan_on_change(self) -> bool:
        return cast(bool, self._init_options.get("scan_on_change", True))

    @property
    def exclude_patterns(self) -> list[str]:
        return cast(list[str], self._init_options.get("exclude_patterns", []))

    @property
    def experimental_cross_file(self) -> bool:
        return cast(bool, self._init_options.get("experimental_cross_file", False))

    def build_graph_async(self, project_path: str) -> None:
        """在后台线程中构建依赖图（不阻塞 LSP 事件循环）。"""
        self.set_project_path(project_path)
        if not self.experimental_cross_file:
            return
        with self._lock:
            if self._building:
                return
            self._building = True
            self._project_path = project_path

        def _build() -> None:
            try:
                from ..analysis.taint.cross_file_analyzer import CrossFileAnalyzer

                analyzer = CrossFileAnalyzer(Path(project_path))
                analyzer.scan_project()
                with self._lock:
                    self._analyzer = analyzer
                logger.info("Cross-file dependency graph built for %s", project_path)
            except (ImportError, RuntimeError, OSError):
                logger.exception("Failed to build cross-file graph")
            finally:
                with self._lock:
                    self._building = False

        t = threading.Thread(target=_build, daemon=True)
        t.start()

    def get_cross_file_findings(self, file_path: str) -> list[dict]:
        """
        获取与 ``file_path`` 相关的跨文件发现。

        Returns:
            Sink 位于当前文件的跨文件 finding 列表。
        """
        if not self.experimental_cross_file:
            return []
        with self._lock:
            analyzer = self._analyzer
        if analyzer is None:
            return []
        return cast(list[dict[str, Any]], analyzer.get_findings(file_path))

    def invalidate(self) -> None:
        """文件变更后标记图需要重建。"""
        if self._project_path:
            self.build_graph_async(self._project_path)


_workspace_ctx = WorkspaceContext()


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------


def detect_language(file_path: str) -> str | None:
    """
    根据文件扩展名检测编程语言。

    Args:
        file_path: 文件路径字符串

    Returns:
        语言标识符（``"javascript"`` / ``"typescript"`` / ``"python"``），
        如果无法识别则返回 ``None``。
    """
    suffix = Path(file_path).suffix.lower()
    return EXTENSION_LANGUAGE_MAP.get(suffix)


def uri_to_filepath(uri: str) -> str:
    """
    将 ``file://`` URI 转换为本地文件路径。

    Args:
        uri: LSP 文档 URI（如 ``file:///c%3A/Users/foo/bar.js``）

    Returns:
        本地文件系统路径字符串。
    """
    parsed = urlparse(uri)
    # 解码百分号编码（如 %3A -> :）
    raw_path = unquote(parsed.path)
    # Windows: /c:/Users/... -> c:/Users/...
    if len(raw_path) >= 3 and raw_path[0] == "/" and raw_path[2] == ":":
        raw_path = raw_path[1:]
    return raw_path


def _coerce_payload(value: Any) -> dict[str, Any]:
    """
    将 pygls 自定义 feature/command 的参数统一转成 dict。

    某些情况下 pygls 会把 JSON object 反序列化成带属性的 Object，
    不能直接调用 ``.get()``。
    """
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    try:
        items = getattr(value, "items", None)
        if callable(items):
            return dict(items())
    except (RuntimeError, TypeError, ValueError) as error:
        logger.debug(
            "lsp_payload_coerce_degraded stage=items value_type=%s error=%s: %s",
            type(value).__name__,
            type(error).__name__,
            error,
        )
    try:
        data = vars(value)
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if not k.startswith("_")}
    except TypeError as error:
        logger.debug(
            "lsp_payload_coerce_degraded stage=vars value_type=%s error=%s: %s",
            type(value).__name__,
            type(error).__name__,
            error,
        )
    return {}


def _comment_prefix_for_language(language: str | None) -> str:
    """返回对应语言的单行注释前缀。"""
    if (language or "").lower() == "python":
        return "#"
    return "//"


def _build_comment_block(lines: list[str], language: str | None, indent: str = "") -> str:
    """按语言生成多行注释块，并保留当前行缩进。"""
    prefix = _comment_prefix_for_language(language)
    rendered: list[str] = []
    for line in lines:
        if not line:
            rendered.append(indent + prefix)
        else:
            rendered.append(f"{indent}{prefix} {line}")
    return "\n".join(rendered)


def _indent_block(text: str, indent: str) -> str:
    """为多行文本整体补齐缩进。"""
    return "\n".join((indent + line) if line else line for line in text.splitlines())


_AEGIS_COMMENT_MARKERS = (
    "Aegis 修复建议",
    "Aegis AI 修复建议",
)


def _is_aegis_generated_comment(line: str) -> bool:
    """判断当前行是否为 Aegis 生成的修复建议注释。"""
    stripped = line.strip()
    if not stripped.startswith(("#", "//")):
        return False
    return any(marker in stripped for marker in _AEGIS_COMMENT_MARKERS)


def _find_aegis_comment_block(lines: list[str], zero_based_line: int) -> tuple[int, int] | None:
    """
    找到包含当前行的 Aegis 注释块。

    Returns:
        (start_line, end_line_exclusive)；若当前行不在 Aegis 注释块中则返回 ``None``。
    """
    if zero_based_line < 0 or zero_based_line >= len(lines):
        return None

    if not lines[zero_based_line].strip().startswith(("#", "//")):
        return None

    marker_line: int | None = None
    cursor = zero_based_line
    while cursor >= 0 and lines[cursor].strip().startswith(("#", "//")):
        if _is_aegis_generated_comment(lines[cursor]):
            marker_line = cursor
            break
        cursor -= 1

    if marker_line is None:
        return None

    end = marker_line + 1
    while end < len(lines) and lines[end].strip().startswith(("#", "//")):
        end += 1

    return marker_line, end


def _is_path_excluded(file_path: str, project_root: str | None, patterns: list[str]) -> bool:
    """按 VS Code 传入的 glob 模式判断当前路径是否应跳过扫描。"""
    if not patterns:
        return False
    path = Path(file_path)
    normalized_full = path.as_posix()
    normalized_rel = normalized_full
    if project_root:
        try:
            normalized_rel = path.relative_to(Path(project_root)).as_posix()
        except ValueError:
            normalized_rel = normalized_full

    candidates = {normalized_full, normalized_rel, "/" + normalized_rel}
    for pattern in patterns:
        normalized_pattern = pattern.replace("\\", "/")
        for candidate in candidates:
            if fnmatch.fnmatch(candidate, normalized_pattern):
                return True
    return False


def _file_path_to_uri(file_path: Path) -> str:
    """把本地文件路径转换为 LSP file URI。"""
    return file_path.resolve().as_uri()


def _discover_workspace_scan_files(project_root: str | None, exclude_patterns: list[str]) -> list[Path]:
    """发现 workspace scan 应覆盖的源码文件，而不是只依赖已打开文档。"""
    if not project_root:
        return []
    root = Path(project_root).resolve()
    if not root.is_dir():
        return []

    scanner = ProjectScanner(
        str(root),
        ignore_patterns=exclude_patterns,
        use_cache=False,
        use_parallel=False,
    )
    files = [path.resolve() for path in scanner._get_code_files() if path.suffix.lower() in EXTENSION_LANGUAGE_MAP]
    return sorted(files, key=lambda path: path.as_posix())


def _is_actionable_example_code(snippet: str) -> bool:
    """
    判断 suggested_code 是否包含真正可替换的代码。

    纯注释示例不应暴露为「应用示例代码」，否则用户会误以为已完成修复。
    """
    for raw_line in snippet.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("//", "#", "/*", "*", "*/", "<!--")):
            continue
        return True
    return False


def _get_line_indent(doc_lines: list[str], zero_based_line: int) -> str:
    """获取指定行的前导缩进。"""
    if 0 <= zero_based_line < len(doc_lines):
        current_line = doc_lines[zero_based_line]
        return current_line[: len(current_line) - len(current_line.lstrip())]
    return ""


def _replacement_range_for_diagnostic(diag: lsp.Diagnostic, doc_lines: list[str]) -> lsp.Range:
    """
    生成适合代码替换的 range：从起始行行首到结束行行尾。
    """
    start_line = diag.range.start.line
    end_line = diag.range.end.line
    if 0 <= end_line < len(doc_lines):
        end_char = len(doc_lines[end_line])
    else:
        end_char = diag.range.end.character
    return lsp.Range(
        start=lsp.Position(line=start_line, character=0),
        end=lsp.Position(line=end_line, character=end_char),
    )


def _build_action_guidance(has_example_fix: bool) -> str:
    """统一 hover/tree 说明，明确示例修复仅展示不可一键应用、C/C++ 仅文本建议。"""
    example_line = (
        "示例修复代码: 仅作文本展示参考，不提供一键替换。"
        if has_example_fix
        else "示例修复代码: 当前规则无额外示例代码，请参考修复建议。"
    )
    return "\n".join(
        [
            "Aegis 可用操作:",
            "- 应用 AI 精准修复: 仅在通过 AST 范围与复扫校验后可替换（C/C++ 已禁用一键应用）。",
            f"- {example_line}",
            "- 插入修复建议注释: 只会插入建议，不会修复代码。",
            "- Ignore / Add to baseline: 接受并隐藏当前问题，不是修复代码。",
        ]
    )


def _filepath_to_uri(file_path: str) -> str:
    """
    将本地文件路径转为 LSP 的 file URI。
    """
    path = Path(file_path).resolve()
    raw = path.as_posix()
    if raw.startswith("/"):
        return "file://" + quote(raw)
    return "file:///" + quote(raw)


def finding_to_diagnostic(
    finding: dict,
    document_uri: str,
    source_code: str | None = None,
    file_path: str | None = None,
) -> lsp.Diagnostic:
    """
    将 rule_engine 的 finding dict 转换为 LSP Diagnostic。

    支持 TDD 7.1/7.2：字符级 range、related_locations → relatedInformation。
    当提供 source_code 与 file_path 时，使用智能模板生成精准修复建议（变量名替换 + 框架推断）。
    """
    # 主诊断 range：优先字符级，否则退化为整行（并显式记录 syntheticRange 标记，不依赖行长猜测）
    raw_sc = finding.get("start_character")
    raw_ec = finding.get("end_character")
    has_char_bounds = (
        isinstance(raw_sc, int)
        and not isinstance(raw_sc, bool)
        and raw_sc >= 0
        and isinstance(raw_ec, int)
        and not isinstance(raw_ec, bool)
        and raw_ec >= 0
    )
    is_synthetic_range = not has_char_bounds
    if all(k in finding for k in ("start_line", "end_line")):
        start_line = max(finding.get("start_line", 1) - 1, 0)
        end_line = max(finding.get("end_line", 1) - 1, 0)
        start_char = raw_sc if has_char_bounds else 0
        end_char = raw_ec if has_char_bounds else 999
        range_ = lsp.Range(
            start=lsp.Position(line=start_line, character=start_char),
            end=lsp.Position(line=end_line, character=end_char),
        )
    else:
        line = max(finding.get("line", 1) - 1, 0)
        range_ = lsp.Range(
            start=lsp.Position(line=line, character=0),
            end=lsp.Position(line=line, character=999),
        )

    severity_str = finding.get("severity", "Medium")
    severity = SEVERITY_MAP.get(severity_str, lsp.DiagnosticSeverity.Warning)
    message = finding.get("details", finding.get("message", "Security issue detected"))
    code = finding.get("type", "UNKNOWN")
    example_fix_available = False

    # ── TaintGraph 污点链附加信息（PHP-TaintGraph 来源）──
    # 将 source 行号和变量名直接嵌入消息，悬停即可看到完整流向
    finding_source = finding.get("source", "")
    if finding_source == "PHP-TaintGraph" and finding.get("taint_var"):
        taint_var = finding["taint_var"]
        src_line = finding.get("taint_source_line", 0)
        sink_line = finding.get("line", 0)
        confidence = finding.get("confidence", "")
        cwe = finding.get("cwe", "")
        chain_info = f"\n\n[污点链] {taint_var} (第 {src_line} 行 Source → 第 {sink_line} 行 Sink)"
        if cwe:
            chain_info += f"  {cwe}"
        if confidence == "low":
            chain_info += "\n⚠ 变量已经过净化函数，建议人工确认净化充分性。"
        message = message.rstrip() + chain_info

    # M1：悬停时即可见修复建议 + 建议修复后的代码（智能模板：变量名替换 + 框架推断）
    fp = file_path or finding.get("file", "")
    if source_code and fp:
        try:
            smart = generate_smart_remediation(finding, source_code, fp)
            message = message.rstrip()
            if not message.endswith("。"):
                message += "。"
            message += "\n修复建议: " + smart.message
            if smart.suggested_code:
                message += "\n建议修复代码:\n" + smart.suggested_code
                example_fix_available = _is_actionable_example_code(smart.suggested_code)
        except (RuntimeError, ValueError, KeyError) as e:
            logger.debug("Smart remediation failed for %s: %s", fp, e)
    if not (source_code and fp) or not message.count("建议修复代码"):
        remediation = _get_remediation_for_rule(str(code).strip())
        if remediation and (remediation.get("remediation") or remediation.get("description")):
            first_tip = (
                (remediation.get("remediation") or [])[0]
                if remediation.get("remediation")
                else remediation.get("description", "")
            )
            if first_tip and "修复建议:" not in message:
                message = message.rstrip()
                if not message.endswith("。"):
                    message += "。"
                message += "\n修复建议: " + first_tip
            if "建议修复代码" not in message:
                if finding_source == "PHP-TaintGraph":
                    php_code = _PHP_REMEDIATION_CODE.get(str(code).strip())
                    if php_code:
                        message += "\n建议修复代码 (PHP):\n" + php_code.strip()
                        example_fix_available = _is_actionable_example_code(php_code)
                else:
                    framework_code = _pick_framework_suggested_code(remediation, fp or finding.get("file", ""))
                    if framework_code:
                        message += "\n建议修复代码:\n" + framework_code.strip()
                        example_fix_available = _is_actionable_example_code(framework_code)
                    elif remediation.get("suggested_code"):
                        suggested_code = remediation["suggested_code"].strip()
                        message += "\n建议修复代码:\n" + suggested_code
                        example_fix_available = _is_actionable_example_code(suggested_code)

    if "Aegis 可用操作:" not in message:
        message = message.rstrip() + "\n\n" + _build_action_guidance(example_fix_available)

    # related_locations -> Diagnostic.relatedInformation（TDD 7.2）
    related: list[lsp.DiagnosticRelatedInformation] = []
    for loc in finding.get("related_locations") or []:
        if not isinstance(loc, dict):
            continue
        loc_file = loc.get("file_path") or loc.get("file") or finding.get("file", "")
        if not loc_file:
            continue
        r_start = max((loc.get("start_line") or 1) - 1, 0)
        r_end = max((loc.get("end_line") or loc.get("start_line") or 1) - 1, 0)
        r_sc = loc.get("start_character", 0)
        r_ec = loc.get("end_character", 999)
        loc_uri = document_uri if loc_file == finding.get("file") else _filepath_to_uri(loc_file)
        loc_range = lsp.Range(
            start=lsp.Position(line=r_start, character=r_sc),
            end=lsp.Position(line=r_end, character=r_ec),
        )
        related.append(
            lsp.DiagnosticRelatedInformation(
                location=lsp.Location(uri=loc_uri, range=loc_range),
                message=loc.get("message", ""),
            )
        )

    # O3：将完整 taint path 数据附加到 diagnostic.data 供 Webview 使用
    diag_data: dict[str, Any] = {}
    if is_synthetic_range:
        diag_data["syntheticRange"] = True
    taint_analysis = finding.get("taint_analysis") or {}
    full_path = taint_analysis.get("full_path")
    if full_path and taint_analysis.get("has_taint_path"):
        diag_data["taintPath"] = full_path
    elif finding.get("taint_details"):
        diag_data["taintPath"] = finding["taint_details"]

    return lsp.Diagnostic(
        range=range_,
        message=message,
        severity=severity,
        source="Aegis AI",
        code=code,
        related_information=related if related else None,
        data=diag_data if diag_data else None,
    )


def _get_remediation_for_rule(rule_id: str) -> dict[str, Any]:
    """
    根据规则类型（如 NOSQL_INJECTION）返回内置修复建议。
    M1：供 Code Action 使用，与 rag_enhancer.BUILTIN_REMEDIATION 一致。
    """
    return cast(dict[str, Any], BUILTIN_REMEDIATION.get(rule_id, {}))


# PHP 专属修复示例代码（TaintGraph finding 时使用，替代 rag_enhancer 里的 JS 示例）
_PHP_REMEDIATION_CODE: dict[str, str] = {
    "SQL_INJECTION": (
        "// PHP 参数化查询（PDO）\n"
        "$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');\n"
        "$stmt->bindParam(':id', $id, PDO::PARAM_INT);\n"
        "$stmt->execute();"
    ),
    "RCE_COMMAND_EXEC": (
        "// PHP 命令执行：使用白名单验证，避免直接传入用户输入\n"
        "$allowed = ['ls', 'pwd', 'whoami'];\n"
        "if (in_array($cmd, $allowed)) {\n"
        "    shell_exec(escapeshellcmd($cmd));\n"
        "}"
    ),
    "XSS_RISK": (
        "// PHP XSS 防御：使用 htmlspecialchars 转义输出\necho htmlspecialchars($user_input, ENT_QUOTES, 'UTF-8');"
    ),
    "OPEN_REDIRECT": (
        "// PHP 开放重定向防御：使用白名单验证目标 URL\n"
        "$allowed_urls = ['https://example.com/page1', 'https://example.com/page2'];\n"
        "if (in_array($url, $allowed_urls)) {\n"
        "    header('Location: ' . $url);\n"
        "} else {\n"
        "    header('Location: /error');\n"
        "}"
    ),
}


def _pick_framework_suggested_code(remediation: dict[str, Any], file_path: str) -> str | None:
    """
    从 BUILTIN_REMEDIATION 条目中选取与当前文件框架匹配的专用示例代码。

    读取文件头部 import 语句推断框架（轻量版，避免引入 ai_analyzer 循环依赖）。
    若无法匹配则返回 None，由调用方回退到通用 suggested_code。

    Args:
        remediation: BUILTIN_REMEDIATION 中单个漏洞类型的 dict
        file_path: 当前文件路径（用于读取 import）

    Returns:
        框架专用示例代码字符串或 None
    """
    framework_code_map: dict[str, str] = remediation.get("framework_suggested_code") or {}
    if not framework_code_map:
        return None

    # 快速读取文件头部推断框架（最多 60 行）
    try:
        path = Path(file_path)
        header = ""
        with path.open(encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= 60:
                    break
                header += line
        header_lower = header.lower()
    except OSError as e:
        logger.debug("Failed to read file header for framework detection: %s", e)
        return None

    # 按优先级匹配
    priority = [
        "mysql2",
        "mysql",
        "sequelize",
        "knex",
        "typeorm",
        "prisma",
        "pymysql",
        "psycopg2",
        "sqlalchemy",
        "django-orm",
        "mongoose",
        "mongodb",
    ]
    for fw in priority:
        if fw in header_lower and fw in framework_code_map:
            return framework_code_map[fw]

    return None


def _remediation_to_comment_text(rule_id: str, language: str | None = None) -> str:
    """将修复建议格式化为可插入的注释文本（多行）。"""
    data = _get_remediation_for_rule(rule_id)
    prefix = _comment_prefix_for_language(language)
    if not data:
        return f"{prefix} Aegis: {rule_id} - 请查阅安全修复指南"
    lines = [f"Aegis 修复建议 ({rule_id}):", f"{data.get('description', '')}"]
    for i, s in enumerate(data.get("remediation") or [], 1):
        lines.append(f"  {i}. {s}")
    refs = data.get("references") or []
    if refs:
        lines.append("参考:")
        for r in refs[:3]:
            lines.append(f"  {r}")
    return _build_comment_block(lines, language)


def _extract_code_context(
    source: str,
    start_line: int,
    end_line: int,
    padding: int = 10,
) -> tuple:
    """
    提取漏洞所在代码块（含前后 padding 行上下文）。

    用于 Code Action 触发 AI 分析时，仅传漏洞周围代码而非整个文件，
    以降低 Token 消耗并提升 AI 生成修复代码的精准度。

    Args:
        source: 文件完整源代码
        start_line: 漏洞起始行（1-indexed）
        end_line: 漏洞结束行（1-indexed）
        padding: 上下各扩展的行数

    Returns:
        (code_snippet, actual_start_line): 代码片段和实际起始行号（1-indexed）
    """
    lines = source.splitlines()
    total = len(lines)
    ctx_start = max(0, start_line - 1 - padding)
    ctx_end = min(total, end_line + padding)
    snippet = "\n".join(lines[ctx_start:ctx_end])
    return snippet, ctx_start + 1


def scan_document(
    source: str,
    file_path: str,
    extra_rule_dirs: list[Path] | None = None,
    rules_allowed_root: Path | None = None,
) -> list[dict]:
    """
    调用 rule_engine 对源代码执行安全扫描。

    Args:
        source: 文件源代码
        file_path: 文件路径
        extra_rule_dirs: 额外 DSL 规则目录（LSP 从 initializationOptions.rules_dirs 传入）
        rules_allowed_root: 规则目录允许根（通常为工作区根）

    Returns:
        finding 列表。
    """
    language = detect_language(file_path)
    if language is None:
        return []

    from ..analysis.rule_engine import analyze_source

    try:
        return cast(
            list[dict[str, Any]],
            analyze_source(
                source,
                file_path,
                language=language,
                extra_rule_dirs=extra_rule_dirs,
                rules_allowed_root=rules_allowed_root,
            ),
        )
    except Exception as e:  # Intentional: re-raises as ScanError
        logger.exception("Scan failed for %s", file_path)
        raise ScanError(str(e)) from e


def _resolve_lsp_rule_dirs(file_path: str, workspace_ctx: WorkspaceContext) -> tuple[list[Path] | None, Path | None]:
    """Resolve LSP custom DSL rule directories within the active workspace root."""
    root_str = getattr(workspace_ctx, "_project_path", None)
    rules_allowed_root = Path(root_str).resolve() if root_str else Path(file_path).resolve().parent
    raw_dirs = list(workspace_ctx._init_options.get("rules_dirs") or [])
    raw_dirs.append(rules_allowed_root / ".aegis" / "rules")

    resolved_dirs: list[Path] = []
    for raw_dir in raw_dirs:
        candidate = Path(raw_dir) if not isinstance(raw_dir, Path) else raw_dir
        if not candidate.is_absolute():
            candidate = rules_allowed_root / candidate
        try:
            resolved = candidate.resolve()
        except (OSError, RuntimeError) as exc:
            logger.debug("Skip unresolved rules_dir %s: %s", candidate, exc)
            continue
        if not resolved.is_dir():
            continue
        try:
            resolved.relative_to(rules_allowed_root)
        except ValueError:
            logger.debug("Skip rules_dir outside workspace: %s", resolved)
            continue
        if resolved not in resolved_dirs:
            resolved_dirs.append(resolved)

    return (resolved_dirs or None, rules_allowed_root)


# ---------------------------------------------------------------------------
# Server 创建
# ---------------------------------------------------------------------------


def create_server() -> LanguageServer:
    """
    创建并配置 Aegis AI Language Server 实例。

    Returns:
        已注册事件处理器的 ``LanguageServer`` 实例。
    """
    server = LanguageServer("aegis-ai-lsp", "v0.1.0")

    @server.feature(lsp.INITIALIZE)
    def on_initialize(params: lsp.InitializeParams) -> None:
        """初始化时读取客户端配置，启动跨文件图构建。"""
        init_opts = _coerce_payload(params.initialization_options)
        _workspace_ctx.configure(init_opts)

        root = None
        if params.root_path:
            root = params.root_path
        elif params.root_uri:
            root = uri_to_filepath(params.root_uri)
        if root:
            _workspace_ctx.set_project_path(root)
            _workspace_ctx.build_graph_async(root)

    @server.feature(lsp.TEXT_DOCUMENT_DID_OPEN)
    def did_open(params: lsp.DidOpenTextDocumentParams) -> None:
        """文件打开时执行安全扫描并发布 Diagnostics。"""
        uri = params.text_document.uri
        _cancel_pending_validation(uri)
        _validate_document(server, uri, params.text_document.text)

    @server.feature(lsp.TEXT_DOCUMENT_DID_SAVE)
    def did_save(params: lsp.DidSaveTextDocumentParams) -> None:
        """文件保存时重新扫描并更新 Diagnostics。"""
        if not _workspace_ctx.scan_on_save:
            return
        text = params.text
        if text is None:
            doc = server.workspace.get_text_document(params.text_document.uri)
            text = doc.source
        _cancel_pending_validation(params.text_document.uri)
        _validate_document(server, params.text_document.uri, text)
        _workspace_ctx.invalidate()

    @server.feature(lsp.TEXT_DOCUMENT_DID_CHANGE)
    def did_change(params: lsp.DidChangeTextDocumentParams) -> None:
        """M2：文件内容变更时防抖后重新扫描并更新 Diagnostics。"""
        if not _workspace_ctx.scan_on_change:
            return
        uri = params.text_document.uri
        _schedule_validation(server, uri)

    # P1-2：扩展命令「扫描当前文件」触发的自定义通知
    @server.feature("aegis/requestScan")
    def on_request_scan(params: dict[str, Any] | None) -> None:
        payload = _coerce_payload(params)
        uri = payload.get("uri", "")
        if not uri:
            return
        try:
            doc = server.workspace.get_text_document(uri)
            _validate_document(server, uri, doc.source)
        except (RuntimeError, KeyError) as e:
            logger.warning("Manual scan failed for %s: %s", uri, e)

    # P1-2 / P5-4：扩展命令「扫描工作区」触发的自定义通知（按 workspace 文件发现扫描）
    @server.thread()
    @server.feature("aegis/requestScanWorkspace")
    def on_request_scan_workspace(_params: dict[str, Any] | None) -> None:
        total = 0
        completed = 0
        scan_id = str((_params or {}).get("scanId") or "")

        def _notify_progress(current: int, total_count: int, uri: str = "") -> None:
            try:
                server.protocol.notify(
                    "aegis/scanProgress",
                    {"scanId": scan_id, "current": current, "total": total_count, "uri": uri},
                )
            except RuntimeError as e:
                logger.debug("Failed to send workspace scan progress: %s", e)

        if not _workspace_scan_lock.acquire(blocking=False):
            logger.info("Ignoring duplicate workspace scan request while another scan is active")
            _notify_progress(0, 0)
            return

        try:
            root = getattr(_workspace_ctx, "_project_path", None)
            files = _discover_workspace_scan_files(root, _workspace_ctx.exclude_patterns)
            total = len(files)
            if total == 0:
                return

            for idx, file_path in enumerate(files, 1):
                uri = _file_path_to_uri(file_path)
                try:
                    try:
                        doc = server.workspace.get_text_document(uri)
                        source = doc.source
                    except (RuntimeError, KeyError):
                        source = file_path.read_text(encoding="utf-8", errors="ignore")
                    _validate_document(server, uri, source)
                except (OSError, RuntimeError, KeyError) as e:
                    logger.warning("Workspace scan failed for %s: %s", uri, e)
                    try:
                        server.protocol.notify(
                            NOTIFICATION_SCAN_ERROR,
                            {"uri": uri, "message": str(e)},
                        )
                    except RuntimeError as send_err:
                        logger.debug("Failed to send workspace scan error: %s", send_err)
                finally:
                    completed = idx
                    _notify_progress(completed, total, uri)
        except (OSError, RuntimeError, KeyError) as e:
            logger.warning("Workspace scan failed: %s", e)
            try:
                server.protocol.notify(
                    NOTIFICATION_SCAN_ERROR,
                    {"uri": "", "message": str(e)},
                )
            except RuntimeError as send_err:
                logger.debug("Failed to send workspace scan error: %s", send_err)
        finally:
            try:
                if total == 0:
                    _notify_progress(0, 0)
                elif completed < total:
                    _notify_progress(total, total)
            finally:
                _workspace_scan_lock.release()

    @server.feature(
        lsp.TEXT_DOCUMENT_CODE_ACTION,
        lsp.CodeActionOptions(code_action_kinds=[lsp.CodeActionKind.QuickFix]),
    )
    def code_action(params: lsp.CodeActionParams) -> list[lsp.CodeAction]:
        """
        M1：对 Aegis AI 的 Diagnostic 提供 Code Action。
        仅处理 context.diagnostics 中 source 为 "Aegis AI" 的项。
        """
        actions: list[lsp.CodeAction] = []
        uri = params.text_document.uri
        doc_lines: list[str] = []
        doc_source_for_actions = ""
        try:
            doc_for_actions = server.workspace.get_text_document(uri)
            doc_source_for_actions = doc_for_actions.source
            doc_lines = doc_source_for_actions.splitlines()
        except (RuntimeError, KeyError):
            doc_for_actions = None

        comment_block = _find_aegis_comment_block(doc_lines, params.range.start.line)
        if comment_block:
            start_line, end_line = comment_block
            if end_line < len(doc_lines):
                delete_end = lsp.Position(line=end_line, character=0)
            else:
                last_line = max(0, len(doc_lines) - 1)
                delete_end = lsp.Position(
                    line=last_line,
                    character=len(doc_lines[last_line]) if doc_lines else 0,
                )
            actions.append(
                lsp.CodeAction(
                    title="Aegis: Remove Inserted Remediation Comments",
                    kind=lsp.CodeActionKind.QuickFix,
                    edit=lsp.WorkspaceEdit(
                        changes={
                            uri: [
                                lsp.TextEdit(
                                    range=lsp.Range(
                                        start=lsp.Position(line=start_line, character=0),
                                        end=delete_end,
                                    ),
                                    new_text="",
                                )
                            ]
                        }
                    ),
                )
            )

        aegis_diagnostics = [
            d
            for d in (params.context.diagnostics or [])
            if (getattr(d, "source", None) or "").strip().lower() == "aegis ai"
        ]
        if not aegis_diagnostics:
            return actions

        for diag in aegis_diagnostics:
            preferred_actions: list[lsp.CodeAction] = []
            replacement_actions: list[lsp.CodeAction] = []
            guidance_actions: list[lsp.CodeAction] = []
            suppression_actions: list[lsp.CodeAction] = []
            rule_id = getattr(diag, "code", None) or ""
            if isinstance(rule_id, lsp.CodeDescription):
                rule_id = ""
            rule_id = str(rule_id).strip() or "UNKNOWN"
            insert_line = diag.range.start.line
            insert_pos = lsp.Position(line=insert_line, character=0)

            # ── O1：Inline Suppression — 忽略此行的此规则 ──
            # 检测文件语言以选择正确的注释风格
            file_path_for_comment = uri_to_filepath(uri)
            lang_for_comment = detect_language(file_path_for_comment)
            comment_text = _remediation_to_comment_text(rule_id, lang_for_comment)
            ignore_prefix = _comment_prefix_for_language(lang_for_comment)
            ignore_comment = f"{ignore_prefix} aegis-ignore: {rule_id}"

            # 获取当前行的缩进
            try:
                doc_for_indent = server.workspace.get_text_document(uri)
                doc_lines = doc_for_indent.source.splitlines()
                indent = _get_line_indent(doc_lines, insert_line)
            except (RuntimeError, KeyError):
                indent = ""

            ignore_edit = lsp.WorkspaceEdit(
                changes={
                    uri: [
                        lsp.TextEdit(
                            range=lsp.Range(start=insert_pos, end=insert_pos),
                            new_text=indent + ignore_comment + "\n",
                        ),
                    ]
                }
            )
            suppression_actions.append(
                lsp.CodeAction(
                    title=f"Aegis: Ignore this finding ({rule_id}, suppression only)",
                    kind=lsp.CodeActionKind.QuickFix,
                    diagnostics=[diag],
                    edit=ignore_edit,
                )
            )

            # ── O1：Inline Suppression — 忽略此行的所有规则 ──
            ignore_all_comment = f"{ignore_prefix} aegis-ignore"

            ignore_all_edit = lsp.WorkspaceEdit(
                changes={
                    uri: [
                        lsp.TextEdit(
                            range=lsp.Range(start=insert_pos, end=insert_pos),
                            new_text=indent + ignore_all_comment + "\n",
                        ),
                    ]
                }
            )
            suppression_actions.append(
                lsp.CodeAction(
                    title="Aegis: Ignore all on this line (suppression only)",
                    kind=lsp.CodeActionKind.QuickFix,
                    diagnostics=[diag],
                    edit=ignore_all_edit,
                )
            )

            # ── O1：Add to Baseline — 将 finding 写入 .aegis-baseline.json ──
            suppression_actions.append(
                lsp.CodeAction(
                    title=f"Aegis: Add to baseline ({rule_id}, suppression only)",
                    kind=lsp.CodeActionKind.QuickFix,
                    diagnostics=[diag],
                    command=lsp.Command(
                        title="Add to baseline",
                        command="aegis.addToBaseline",
                        arguments=[
                            {
                                "uri": uri,
                                "rule_id": rule_id,
                                "line": diag.range.start.line + 1,
                                "message": diag.message[:200],
                            }
                        ],
                    ),
                )
            )

            # M1 4.3：插入修复建议注释
            new_text = _indent_block(comment_text, indent) + "\n"
            edit = lsp.WorkspaceEdit(
                changes={
                    uri: [
                        lsp.TextEdit(range=lsp.Range(start=insert_pos, end=insert_pos), new_text=new_text),
                    ]
                }
            )
            guidance_actions.append(
                lsp.CodeAction(
                    title=f"Aegis: 插入修复建议注释（{rule_id}，不会修复代码）",
                    kind=lsp.CodeActionKind.QuickFix,
                    diagnostics=[diag],
                    edit=edit,
                )
            )

            # WP7：示例修复属于模板/参考性质，标记为不可应用，不再暴露整行替换 WorkspaceEdit。
            # C/C++ 文件同样关闭一键应用修复，仅保留文本建议注释与基线/忽略操作。
            if lang_for_comment not in {"c", "cpp"}:
                diag_data = getattr(diag, "data", None)
                is_synthetic_diag = bool(isinstance(diag_data, dict) and diag_data.get("syntheticRange"))
                preview_args: dict[str, Any] = {
                    "uri": uri,
                    "rule_id": rule_id,
                    "start_line": diag.range.start.line + 1,
                    "end_line": diag.range.end.line + 1,
                    "message": diag.message[:500],
                }
                if is_synthetic_diag:
                    preview_args["synthetic_range"] = True
                else:
                    preview_args["start_character"] = diag.range.start.character
                    preview_args["end_character"] = diag.range.end.character
                preferred_actions.append(
                    lsp.CodeAction(
                        title=f"Aegis: Preview AI Fix ({rule_id})",
                        kind=lsp.CodeActionKind.QuickFix,
                        diagnostics=[diag],
                        command=lsp.Command(
                            title="Preview AI Fix",
                            command="aegisAI.previewFix",
                            arguments=[preview_args],
                        ),
                        is_preferred=True,
                    )
                )
            actions.extend(preferred_actions)
            actions.extend(replacement_actions)
            actions.extend(guidance_actions)
            actions.extend(suppression_actions)
        return actions

    # ── O1: aegis.addToBaseline 命令处理（Code Action command 触发）──
    @server.command("aegis.addToBaseline")
    # pygls 2.1 inspects runtime annotations and calls issubclass() on them.
    # Keep the varargs annotation static-only so Python 3.10 receives the raw LSP payload.
    def on_add_to_baseline(*args):  # type: (*Any) -> None
        """将 finding 加入 .aegis-baseline.json（工作区根目录）。"""
        if not args:
            return
        params = _coerce_payload(args[0])
        finding_uri = params.get("uri", "")
        rule_id = params.get("rule_id", "UNKNOWN")
        line = int(params.get("line", 0))
        if not finding_uri or not line:
            return

        file_path = uri_to_filepath(finding_uri)
        # 推断工作区根目录
        project_root = None
        root_str = getattr(_workspace_ctx, "_project_path", None)
        if root_str:
            project_root = Path(root_str)
        else:
            project_root = Path(file_path).parent

        baseline_path = project_root / ".aegis-baseline.json"
        try:
            baseline = Baseline.load(baseline_path)
        except BaselineLoadError as exc:
            logger.warning("Cannot update corrupt baseline: %s", exc)
            try:
                server.window_show_message(
                    lsp.ShowMessageParams(
                        type=lsp.MessageType.Error,
                        message=f"Aegis: Cannot update baseline because {baseline_path.name} is invalid.",
                    )
                )
            except (OSError, RuntimeError) as notify_error:
                logger.debug("Failed to notify corrupt baseline: %s", notify_error)
            return

        finding_like = {
            "type": rule_id,
            "file": file_path,
            "line": line,
        }
        baseline.add_findings({file_path: [finding_like]}, project_root)
        baseline.save(baseline_path, project_root)
        logger.info("Added finding to baseline: %s:%s@L%d", rule_id, file_path, line)
        try:
            server.window_show_message(
                lsp.ShowMessageParams(
                    type=lsp.MessageType.Info,
                    message=f"Aegis: 已加入 baseline -> {baseline_path.name} ({rule_id})",
                )
            )
            server.window_log_message(
                lsp.LogMessageParams(
                    type=lsp.MessageType.Info,
                    message=f"[Aegis] Baseline updated: {baseline_path}",
                )
            )
        except RuntimeError as e:
            logger.debug("Failed to notify baseline update: %s", e)

        # 重新扫描当前文件以刷新 diagnostics（baseline 中的 finding 将被过滤）
        try:
            doc = server.workspace.get_text_document(finding_uri)
            _validate_document(server, finding_uri, doc.source)
        except (RuntimeError, KeyError) as error:
            logger.debug(
                "baseline_refresh_degraded uri=%s error=%s: %s",
                finding_uri,
                type(error).__name__,
                error,
            )

    # ── O2: aegis/generateFix — 为 Diff Preview 生成 AI 修复代码 ──
    @server.feature("aegis/generateFix")
    def on_generate_fix(params: dict[str, Any] | None) -> dict[str, Any] | None:
        """生成 AI 修复代码并返回给客户端预览。"""
        payload = _coerce_payload(params)
        if not payload:
            return None
        fix_uri = payload.get("uri", "")
        rule_id = str(payload.get("rule_id", "UNKNOWN")).strip()
        start_line = int(payload.get("start_line", 0))
        end_line = int(payload.get("end_line", start_line))
        start_character = payload.get("start_character")
        end_character = payload.get("end_character")
        synthetic_range = bool(payload.get("synthetic_range"))
        message = payload.get("message", "")

        if not synthetic_range and start_character is not None and end_character is not None:
            for cached_diag in _published_diagnostics_cache.get(fix_uri, []):
                cached_code = str(getattr(cached_diag, "code", "") or "").strip()
                cached_data = getattr(cached_diag, "data", None)
                if (
                    isinstance(cached_data, dict)
                    and cached_data.get("syntheticRange") is True
                    and (not cached_code or cached_code.upper() == rule_id.upper())
                    and cached_diag.range.start.line + 1 == start_line
                    and cached_diag.range.end.line + 1 == end_line
                    and cached_diag.range.start.character == start_character
                    and cached_diag.range.end.character == end_character
                ):
                    synthetic_range = True
                    break
        if not synthetic_range and start_character == 0 and end_character == 999:
            for cached_finding in _findings_cache.get(fix_uri, []):
                cf_line = int(cached_finding.get("start_line") or cached_finding.get("line") or 0)
                cf_type = str(cached_finding.get("type") or "").strip().upper()
                cf_rule = str(cached_finding.get("rule_id") or "").strip().upper()
                if (
                    cf_line == start_line
                    and (cf_type == rule_id.upper() or cf_rule == rule_id.upper())
                    and (cached_finding.get("start_character") is None or cached_finding.get("end_character") is None)
                ):
                    synthetic_range = True
                    break

        def _error_response(error_code: str, error_message: str) -> dict[str, Any]:
            return {
                "uri": fix_uri,
                "rule_id": rule_id,
                "applicable": False,
                "error_code": error_code,
                "error_message": error_message,
                "start_line": start_line,
                "end_line": end_line,
                "requires_review": True,
            }

        if not fix_uri or not start_line:
            return None

        file_path = uri_to_filepath(fix_uri)
        lang = detect_language(file_path)

        if is_cpp_context({"file": file_path, "language": lang}, lang):
            return _error_response(
                "cpp_apply_disabled",
                "C/C++ automatic fix application is disabled; review text remediation guidance manually.",
            )

        # 获取文档源码
        try:
            doc = server.workspace.get_text_document(fix_uri)
            source = doc.source
        except (RuntimeError, KeyError):
            return None

        finding_like: dict[str, Any] = {
            "type": rule_id,
            "severity": "High",
            "file": file_path,
            "line": start_line,
            "start_line": start_line,
            "end_line": end_line,
            "details": message,
            "language": lang,
        }
        if synthetic_range:
            finding_like["synthetic_range"] = True
        else:
            if isinstance(start_character, int) and not isinstance(start_character, bool) and start_character >= 0:
                finding_like["start_character"] = start_character
            if isinstance(end_character, int) and not isinstance(end_character, bool) and end_character >= 0:
                finding_like["end_character"] = end_character
        if AI_ANALYZER_AVAILABLE and build_local_fix_analysis is not None:
            local_result = build_local_fix_analysis(finding_like, source, lang)
            if local_result is not None and local_result.fixed_code:
                return {
                    "uri": fix_uri,
                    "rule_id": rule_id,
                    "fixed_code": local_result.fixed_code,
                    "confidence": local_result.confidence,
                    "fix_suggestion": local_result.fix_suggestion or "",
                    "start_line": local_result.fix_start_line or start_line,
                    "end_line": local_result.fix_end_line or end_line,
                    "requires_review": local_result.requires_review,
                }

        # 尝试从 AI 缓存获取
        ai_analyzer_inst = getattr(server, "_ai_analyzer", None)
        if AI_ANALYZER_AVAILABLE and ai_analyzer_inst is None:
            try:
                ai_analyzer_inst = AIAnalyzer(enabled=bool(_workspace_ctx._init_options.get("ai_enabled", True)))
                cast(Any, server)._ai_analyzer = ai_analyzer_inst
            except (ImportError, RuntimeError):
                ai_analyzer_inst = None

        if ai_analyzer_inst is None or not getattr(ai_analyzer_inst, "enabled", False):
            return _error_response(
                "provider_not_configured",
                "AI provider is not configured. Set Aegis › AI: Provider and the matching API key.",
            )

        cache_key = (fix_uri, rule_id, start_line, start_character, end_line, end_character)
        ai_cache = getattr(server, "_ai_cache", {})
        result = ai_cache.get(cache_key) if ai_cache else None

        if result is None:
            try:
                result = ai_analyzer_inst.analyze_finding(
                    finding_like,
                    language=lang,
                    source_code=source,
                )
                if result and ai_cache is not None:
                    ai_cache[cache_key] = result
            except (RuntimeError, KeyError, ValueError) as e:
                logger.warning("generateFix AI analyze failed: %s", e)
                return _error_response("provider_unavailable", f"AI provider request failed: {e}")

        if not result:
            return _error_response("provider_unavailable", "AI provider did not return a result.")

        if getattr(result, "error_code", None):
            return _error_response(
                str(result.error_code),
                str(result.error_message or "AI fix request failed."),
            )

        if not result.fixed_code:
            return _error_response(
                "no_applicable_fix",
                "AI reviewed this finding but did not return a safe replacement.",
            )

        extra_rule_dirs: list[Path] | None = None
        rules_allowed_root: Path | None = None
        try:
            extra_rule_dirs, rules_allowed_root = _resolve_lsp_rule_dirs(file_path, _workspace_ctx)
        except RuntimeError as e:
            logger.debug("Resolving rules_dirs for generateFix validation: %s", e)

        validation = validate_applicable_fix(
            source=source,
            file_path=file_path,
            language=lang,
            finding=finding_like,
            replacement_code=result.fixed_code,
            start_line=result.fix_start_line or start_line,
            start_character=result.fix_start_character
            if result.fix_start_character is not None
            else (int(start_character) if isinstance(start_character, int) else None),
            end_line=result.fix_end_line or end_line,
            end_character=result.fix_end_character
            if result.fix_end_character is not None
            else (int(end_character) if isinstance(end_character, int) else None),
            is_example=False,
            extra_rule_dirs=extra_rule_dirs,
            rules_allowed_root=rules_allowed_root,
            disabled_rules=set(_workspace_ctx.disabled_rules),
        )
        if not validation.applicable:
            return _error_response(
                "fix_rejected",
                validation.rejection_reason or "Fix rejected by AST safety verification.",
            )

        return {
            "uri": fix_uri,
            "rule_id": rule_id,
            "applicable": True,
            "fixed_code": result.fixed_code,
            "confidence": result.confidence,
            "fix_suggestion": result.fix_suggestion or "",
            "start_line": validation.start_line or start_line,
            "start_character": validation.start_character,
            "end_line": validation.end_line or end_line,
            "end_character": validation.end_character,
            "requires_review": result.requires_review,
            "status": getattr(result, "status", "complete"),
            "provider_used": getattr(result, "provider_used", None),
        }

    # ── O3: aegis/getTaintPath — 返回指定 finding 的完整 taint path ──
    @server.feature("aegis/getTaintPath")
    def on_get_taint_path(params: dict[str, Any] | None) -> dict[str, Any] | None:
        """返回指定 finding 的完整 taint path 用于 Webview 渲染。"""
        payload = _coerce_payload(params)
        if not payload:
            return None
        tp_uri = payload.get("uri", "")
        tp_line = int(payload.get("line", 0))
        tp_rule_id = str(payload.get("ruleId", "")).strip()
        if not tp_uri or not tp_line:
            return None

        cached = _findings_cache.get(tp_uri, [])
        for f in cached:
            f_line = int(f.get("line", 0))
            f_type = str(f.get("type", f.get("rule_id", ""))).strip()
            if f_line == tp_line and f_type == tp_rule_id:
                taint_analysis = f.get("taint_analysis") or {}
                full_path = taint_analysis.get("full_path")
                if full_path:
                    return {
                        "vulnType": f_type,
                        "severity": f.get("severity", "Medium"),
                        "taintPath": full_path,
                    }
                # Fallback: taint_details from to_dict()
                taint_details = f.get("taint_details")
                if taint_details:
                    return {
                        "vulnType": f_type,
                        "severity": f.get("severity", "Medium"),
                        "taintPath": taint_details,
                    }
                return None
        return None

    return server


def _cancel_pending_validation(uri: str) -> None:
    """M2：取消该 URI 的待执行防抖验证（限流：同一文档仅保留最新一次）。"""
    with _pending_lock:
        timer = _pending_validation.pop(uri, None)
    if timer is not None:
        try:
            timer.cancel()
        except RuntimeError as e:
            logger.debug("Failed to cancel pending timer for %s: %s", uri, e)


def _schedule_validation(server: LanguageServer, uri: str, delay: float = DEBOUNCE_SECONDS) -> None:
    """为指定文档安排一次防抖验证。"""
    _cancel_pending_validation(uri)
    timer = threading.Timer(
        delay,
        _debounced_validate,
        args=(server, uri),
    )
    timer.daemon = True
    with _pending_lock:
        _pending_validation[uri] = timer
    timer.start()


def _debounced_validate(server: LanguageServer, uri: str) -> None:
    """M2：防抖到期后从 workspace 取当前文档内容并执行验证。"""
    with _pending_lock:
        _pending_validation.pop(uri, None)
    try:
        doc = server.workspace.get_text_document(uri)
        source = doc.source
    except (RuntimeError, KeyError):
        server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(uri=uri, diagnostics=[]))
        return
    _validate_document(server, uri, source)


def _mark_diagnostics_stale(
    diagnostics: list[lsp.Diagnostic],
    *,
    reason: str,
) -> list[lsp.Diagnostic]:
    """Return shallow-cloned diagnostics annotated as stale without mutating cached entries."""
    stale_prefix = "[Stale / 扫描未完成] "
    marked: list[lsp.Diagnostic] = []
    for diag in diagnostics:
        message = diag.message if diag.message.startswith(stale_prefix) else f"{stale_prefix}{diag.message}"
        data: dict[str, Any] = dict(diag.data) if isinstance(diag.data, dict) else {}
        data["stale"] = True
        data["staleReason"] = reason
        marked.append(
            lsp.Diagnostic(
                range=diag.range,
                message=message,
                severity=diag.severity,
                code=diag.code,
                code_description=diag.code_description,
                source=diag.source,
                tags=diag.tags,
                related_information=diag.related_information,
                data=data,
            )
        )
    return marked


def _notify_incomplete_scan(
    server: LanguageServer,
    uri: str,
    *,
    status: str,
    reason: str,
    message: str,
) -> None:
    """Handle timeout/error without clearing prior diagnostics or polluting caches."""
    previous_diags = _published_diagnostics_cache.get(uri)
    has_previous = bool(previous_diags)
    if previous_diags:
        stale_diags = _mark_diagnostics_stale(previous_diags, reason=reason)
        server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(uri=uri, diagnostics=stale_diags))

    payload = {
        "uri": uri,
        "status": status,
        "reason": reason,
        "message": message,
        "stale": has_previous,
    }
    for notification in (NOTIFICATION_SCAN_INCOMPLETE, NOTIFICATION_SCAN_ERROR):
        try:
            server.protocol.notify(notification, payload)
        except RuntimeError as send_err:
            logger.debug("Failed to send %s notification: %s", notification, send_err)

    try:
        server.window_show_message(
            lsp.ShowMessageParams(
                type=lsp.MessageType.Warning,
                message=f"Aegis：扫描未完成（{reason}）：{message}",
            )
        )
    except RuntimeError as show_err:
        logger.debug("Failed to send window/showMessage for incomplete scan: %s", show_err)


def _validate_document(server: LanguageServer, uri: str, source: str) -> None:
    """
    内部：扫描文档并发布 Diagnostics。

    TDD 7.3：发布前校验文档 version，若已变更则丢弃本次结果并清空诊断。
    Status Bar：扫描前发送 ``aegis/scanStart``，完成后发送 ``aegis/scanEnd``
    （含 ``issueCount``），供前端 Status Bar 实时更新。
    """
    file_path = uri_to_filepath(uri)
    language = detect_language(file_path)

    if language is None:
        server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(uri=uri, diagnostics=[]))
        return

    project_root = getattr(_workspace_ctx, "_project_path", None)
    if _is_path_excluded(file_path, project_root, _workspace_ctx.exclude_patterns):
        logger.info("Skipping excluded file for LSP scan: %s", file_path)
        server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(uri=uri, diagnostics=[]))
        return

    # P1-3：文件过大则跳过并清空诊断
    fpath = Path(file_path)
    if fpath.exists():
        file_size = get_file_size(
            fpath,
            logger=logger,
            component="lsp_scan",
        )
        if file_size is not None and file_size > MAX_FILE_SIZE_BYTES:
            logger.info(
                "Skipping oversized file (%d bytes): %s",
                file_size,
                file_path,
            )
            server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(uri=uri, diagnostics=[]))
            return

    # ── 通知前端：扫描开始 ───────────────────────────────────────────────────
    try:
        server.protocol.notify("aegis/scanStart", {"uri": uri})
    except RuntimeError as e:
        logger.debug("Failed to send scanStart notification: %s", e)

    # 记录扫描开始时的文档版本（若有）
    version_before: int | None = None
    try:
        doc = server.workspace.get_text_document(uri)
        version_before = doc.version
    except RuntimeError as e:
        logger.debug("Failed to get document version: %s", e)

    # Resolve initializationOptions.rules_dirs and the workspace-local .aegis/rules directory.
    extra_rule_dirs: list[Path] | None = None
    rules_allowed_root: Path | None = None
    try:
        extra_rule_dirs, rules_allowed_root = _resolve_lsp_rule_dirs(file_path, _workspace_ctx)
    except RuntimeError as e:
        logger.debug("Resolving rules_dirs: %s", e)

    def _run_scan_with_timeout(scan_source: str) -> list[dict]:
        # P1-3 / WP1：单次扫描超时，禁止阻塞等待超时线程或返回空结果冒充“无问题”
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        future = executor.submit(
            scan_document,
            scan_source,
            file_path,
            extra_rule_dirs,
            rules_allowed_root,
        )
        try:
            return cast(list[dict], future.result(timeout=SCAN_TIMEOUT_SECONDS))
        except concurrent.futures.TimeoutError as exc:
            future.cancel()
            executor.shutdown(wait=False, cancel_futures=True)
            logger.warning(
                "Scan timed out after %.2fs for %s",
                SCAN_TIMEOUT_SECONDS,
                file_path,
            )
            raise ScanTimeoutError(f"Scan timed out after {SCAN_TIMEOUT_SECONDS:.2f}s for {file_path}") from exc
        finally:
            executor.shutdown(wait=False)

    def _rescan_affected_file(affected_file_path: str) -> None:
        """Rescan an importer affected by an export signature change."""
        affected_path = Path(affected_file_path)
        try:
            affected_uri = _file_path_to_uri(affected_path)
        except ValueError:
            logger.debug("Skip affected file with invalid URI path: %s", affected_file_path)
            return

        try:
            affected_doc = server.workspace.get_text_document(affected_uri)
            affected_source = affected_doc.source
        except (RuntimeError, KeyError):
            try:
                affected_source = affected_path.read_text(encoding="utf-8")
            except OSError as e:
                logger.debug("Skip unreadable affected file %s: %s", affected_file_path, e)
                return

        _incremental_analyzer.invalidate(affected_file_path)
        _validate_document(server, affected_uri, affected_source)

    # O5: 增量分析 — 检测是否只有部分函数变化，尝试复用缓存
    findings: list[dict] = []
    _incremental_used = False
    _scan_performed = False
    changed_funcs, full_rescan = _incremental_analyzer.get_changed_functions(file_path, source, language)
    if not full_rescan and not changed_funcs:
        # 完全未变化 — 使用缓存结果
        cached_findings = _incremental_analyzer.get_cached_findings(file_path)
        if cached_findings is not None:
            findings = cached_findings
            _incremental_used = True
            logger.debug("Incremental: using cached findings for %s", file_path)

    if not full_rescan and changed_funcs:
        partial_source = _incremental_analyzer.build_partial_source(file_path, source, language, changed_funcs)
        if partial_source is not None:
            logger.debug("Incremental: scanning changed functions for %s: %s", file_path, changed_funcs)
            try:
                partial_findings = _run_scan_with_timeout(partial_source)
            except ScanTimeoutError as e:
                logger.warning("Partial incremental scan timed out for %s: %s", file_path, e)
                _notify_incomplete_scan(
                    server,
                    uri,
                    status=e.status,
                    reason=e.reason,
                    message=str(e),
                )
                return
            except ScanError as e:
                logger.debug("Partial incremental scan failed for %s, falling back to full scan: %s", file_path, e)
            else:
                partial_findings = _incremental_analyzer.filter_findings_for_functions(
                    file_path,
                    source,
                    language,
                    changed_funcs,
                    partial_findings,
                )
                findings = _incremental_analyzer.merge_partial_findings(
                    file_path,
                    changed_funcs,
                    partial_findings,
                    code=source,
                    language=language,
                )
                _incremental_used = True
                _scan_performed = True

    if not _incremental_used:
        try:
            findings = _run_scan_with_timeout(source)
            _scan_performed = True
        except ScanTimeoutError as e:
            logger.warning("Scan timed out for %s: %s", file_path, e)
            _notify_incomplete_scan(
                server,
                uri,
                status=e.status,
                reason=e.reason,
                message=str(e),
            )
            return
        except ScanError as e:
            logger.warning("Scan error for %s: %s", file_path, e)
            _notify_incomplete_scan(
                server,
                uri,
                status=e.status,
                reason=e.reason,
                message=str(e),
            )
            return

    if _scan_performed:
        # O5: 更新增量缓存
        _incremental_analyzer.update_cache(file_path, source, language, findings)

        # O5: 更新依赖追踪 & 检查是否需要重扫导入方
        project_root_str = getattr(_workspace_ctx, "_project_path", None) or str(Path(file_path).parent)
        _dependency_tracker.update_imports(file_path, source, language, project_root_str)
        had_export_hash = _dependency_tracker.has_export_hash(file_path)
        if _dependency_tracker.update_export_hash(file_path, source) and had_export_hash:
            affected = _dependency_tracker.get_affected_files(file_path) - {file_path}
            for affected_fp in affected:
                logger.info("O5: export change in %s triggers rescan of %s", file_path, affected_fp)
                _rescan_affected_file(affected_fp)

    # 合并跨文件分析结果
    cross_file_findings = _workspace_ctx.get_cross_file_findings(file_path)
    if cross_file_findings:
        findings = findings + cross_file_findings
        logger.info(
            "Merged %d cross-file findings for %s",
            len(cross_file_findings),
            file_path,
        )

    # 过滤已禁用的规则
    disabled = set(_workspace_ctx.disabled_rules)
    if disabled:
        findings = [f for f in findings if f.get("type", f.get("rule_id", "")) not in disabled]

    # O1: 过滤 aegis-ignore 行级抑制
    from ..scanner.baseline import filter_suppressed_findings

    findings = filter_suppressed_findings(findings, source)

    # O1: 过滤 .aegis-baseline.json 中的已抑制 findings
    project_root = None
    root_str = getattr(_workspace_ctx, "_project_path", None)
    if root_str:
        project_root = Path(root_str)
    else:
        project_root = Path(file_path).parent
    baseline_path = project_root / ".aegis-baseline.json"
    if baseline_path.exists():
        try:
            baseline = Baseline.load(baseline_path)
            findings = [f for f in findings if not baseline.contains(f, project_root)]
        except (OSError, ValueError) as e:
            logger.debug("Failed to load baseline: %s", e)

    # 过滤低于最低严重度的发现
    _severity_order = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    min_sev = _severity_order.get(_workspace_ctx.severity_minimum, 1)
    if min_sev > 1:
        findings = [f for f in findings if _severity_order.get(f.get("severity", "Medium"), 2) >= min_sev]

    # 发布前再次读取版本；若文档已被用户修改，丢弃本次结果并清空诊断
    try:
        doc = server.workspace.get_text_document(uri)
        if version_before is not None and doc.version != version_before:
            logger.info(
                "Document %s version changed (%s -> %s), skipping publish",
                uri,
                version_before,
                doc.version,
            )
            _schedule_validation(server, uri, delay=0.05)
            return
    except RuntimeError as e:
        logger.debug("Failed to check document version: %s", e)

    diagnostics = [finding_to_diagnostic(f, uri, source_code=source, file_path=file_path) for f in findings]
    issue_count = len(diagnostics)

    # O3 / WP1: 仅在扫描完整完成后更新 findings 与 diagnostics 缓存
    _findings_cache[uri] = findings
    _published_diagnostics_cache[uri] = diagnostics

    logger.info(
        "Published %d diagnostics for %s (%s)",
        issue_count,
        file_path,
        language,
    )
    server.text_document_publish_diagnostics(lsp.PublishDiagnosticsParams(uri=uri, diagnostics=diagnostics))

    # ── 通知前端：扫描结束（含状态与问题数量，驱动 Status Bar 更新）─────────────
    try:
        server.protocol.notify("aegis/scanEnd", {"uri": uri, "issueCount": issue_count, "status": "complete"})
    except RuntimeError as e:
        logger.debug("Failed to send scanEnd notification: %s", e)

    # AI provider calls are intentionally not pre-cached here. They must be
    # triggered only by an explicit user action through aegis/generateFix.
