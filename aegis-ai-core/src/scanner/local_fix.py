"""Local fix helpers and C/C++ auto-apply guardrails (WP7).

Policy:
- C/C++ automatic fix application is disabled (text guidance only).
- Destructive rewrites such as replacing assignment `=` with comparison `==` are removed.
- AST-verified fix validation lives in ``src.scanner.fix_validator``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_CPP_EXTENSIONS = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hxx")
_CPP_LANGUAGES = frozenset({"c", "cpp", "c++"})


@dataclass(frozen=True)
class _LocalFixReplacement:
    fixed_code: str
    fix_suggestion: str
    explanation: str
    confidence: float
    start_line: int
    end_line: int


def _coerce_line_number(value: Any, fallback: int | None) -> int | None:
    try:
        if value is None:
            return fallback
        line = int(value)
        return line if line > 0 else fallback
    except (TypeError, ValueError):
        return fallback


def _coerce_char_offset(value: Any, fallback: Any) -> int | None:
    for candidate in (value, fallback):
        if candidate is None or isinstance(candidate, bool):
            continue
        try:
            coerced = int(candidate)
        except (TypeError, ValueError):
            continue
        if coerced >= 0:
            return coerced
    return None


def is_cpp_context(finding: dict[str, Any], language: str | None) -> bool:
    """Return True when the finding belongs to a C or C++ source file."""
    file_path = str(finding.get("file") or finding.get("file_path") or "")
    lang = str(language or finding.get("language") or "").lower().strip()
    return lang in _CPP_LANGUAGES or file_path.lower().endswith(_CPP_EXTENSIONS)


def _build_local_cpp_fix_replacement(
    finding: dict[str, Any],
    source_code: str | None,
    language: str | None,
) -> _LocalFixReplacement | None:
    """C/C++ local auto-apply replacements are disabled (WP7); always return None."""
    _ = (finding, source_code, language)
    return None


def _build_framework_fix_guidance(vuln_type: str, framework_hints: list[str]) -> str:
    """Return framework-aware remediation guidance injected into the AI analysis prompt."""
    hints_lower = [h.lower() for h in framework_hints]

    if vuln_type == "SQL_INJECTION":
        if "mysql2" in hints_lower:
            return (
                "使用 mysql2 参数化查询：`connection.execute('SELECT * FROM t WHERE id = ?', [id])`，"
                "或 `connection.query('...WHERE id = ?', [id], callback)`。禁止字符串拼接 SQL。"
            )
        if "sequelize" in hints_lower:
            return (
                "使用 Sequelize 参数化：`Model.findAll({ where: { id: value } })` "
                "或原始查询 `sequelize.query('...WHERE id = :id', { replacements: { id } })`。"
            )
        if any(k in hints_lower for k in ("pymysql", "psycopg2")):
            return "使用参数化查询：`cursor.execute('SELECT * FROM t WHERE id = %s', (id,))`。禁止 f-string/format 拼接 SQL。"
        if "sqlalchemy" in hints_lower or "django-orm" in hints_lower:
            return (
                "使用 ORM 查询（filter/where）代替原始 SQL。"
                "若必须用原始 SQL，使用 `text('... WHERE id = :id').bindparams(id=val)`。"
            )
        return "使用参数化查询（Prepared Statements），禁止字符串拼接 SQL。"

    if vuln_type == "NOSQL_INJECTION":
        if "mongoose" in hints_lower:
            return (
                "使用 Mongoose 查询前对操作符字段进行类型检查："
                "`if (typeof id !== 'string') throw new Error()`，"
                "再传入 `Model.findOne({ _id: id })`。避免直接传入未验证的对象。"
            )
        if "mongodb" in hints_lower:
            return "对查询字段做严格类型检查（string/ObjectId），禁止将用户对象直接作为查询条件，防止 `$where`/`$ne` 注入。"
        return "对 NoSQL 查询参数做严格类型检查，避免将用户输入对象直接作为查询条件。"

    if vuln_type == "XSS":
        if "express" in hints_lower:
            return "服务端：用 `he.encode()` 或 `DOMPurify.sanitize()` 净化输出；前端避免 `innerHTML`，改用 `textContent`。"
        return "对所有输出进行 HTML 实体编码，禁止使用 `innerHTML` 直接插入用户数据。"

    if vuln_type == "RCE_COMMAND_EXEC":
        return (
            "避免 `eval`/`exec`/`child_process.exec`；若必须执行命令，使用 `child_process.execFile` 加白名单参数数组。"
        )

    if vuln_type == "PATH_TRAVERSAL":
        return "使用 `path.resolve()` 规范化路径后，断言其以允许的根目录开头（`startsWith(allowedBase)`）。"

    if vuln_type == "SSRF":
        return (
            "对目标 URL 进行严格校验：1) 解析 URL 获取主机名；2) 使用白名单限制允许访问的域名；"
            "3) 拒绝访问私有 IP 段（127.x.x.x、10.x.x.x、172.16-31.x.x、169.254.x.x）；"
            "4) 仅允许 http/https 协议。Python 示例：使用 `ipaddress` 模块校验解析后的 IP。"
        )

    if vuln_type == "BUFFER_OVERFLOW":
        return (
            "C/C++ 固定字符数组写入必须限制目标容量。"
            "对 `strcpy(dst, src)`，若 `dst` 是可见的 `char[N]` 数组或结构体数组成员，"
            "返回两行替换代码：`strncpy(dst, src, sizeof(dst) - 1);` "
            "以及 `dst[sizeof(dst) - 1] = '\\0';`。"
            "对 `cin >> buffer`，使用带宽度限制的读取方式，或扩大替换范围补充必要 include。"
            "不要继续使用 `strcpy`、`gets` 或不带宽度限制的 `cin >>`。"
        )

    return ""


__all__ = [
    "_LocalFixReplacement",
    "_build_framework_fix_guidance",
    "_build_local_cpp_fix_replacement",
    "_coerce_char_offset",
    "_coerce_line_number",
    "is_cpp_context",
]
