# scanner - 漏扫工具模块
"""
漏扫工具模块：批量扫描、报告生成、CLI 工具
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .changes_scanner import scan_changes
    from .project_scanner import ProjectScanner
    from .report_generator import ReportGenerator


def cli_main(*args: Any, **kwargs: Any) -> Any:
    """Lazily dispatch to the CLI entrypoint without eager module import side effects."""
    from .cli import main

    return main(*args, **kwargs)


def __getattr__(name: str) -> Any:
    if name == "ProjectScanner":
        from .project_scanner import ProjectScanner

        return ProjectScanner
    if name == "ReportGenerator":
        from .report_generator import ReportGenerator

        return ReportGenerator
    if name == "scan_changes":
        from .changes_scanner import scan_changes

        return scan_changes
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = ["ProjectScanner", "ReportGenerator", "cli_main", "scan_changes"]
