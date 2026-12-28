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


__all__ = [
    "_LocalFixReplacement",
    "_build_local_cpp_fix_replacement",
    "_coerce_line_number",
    "is_cpp_context",
]
