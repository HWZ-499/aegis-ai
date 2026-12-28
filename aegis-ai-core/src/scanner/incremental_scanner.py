# incremental_scanner.py - 增量扫描器
"""
增量扫描功能：只扫描修改的文件，提高扫描效率。
统一复用 git_changes 模块收集变更，不再维护第二套 Git 调用。
"""

from __future__ import annotations

import difflib
import logging
import sys
from datetime import datetime
from pathlib import Path

# 添加项目根目录到 Python 路径
_current_dir = Path(__file__).parent
_project_root = _current_dir.parent.parent.parent  # aegis-ai-core
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

from src.analysis.base.encoding_utils import split_source_lines
from src.scanner.git_changes import (
    REGULAR_FILE_MODES,
    FileEncodingError,
    FileReadError,
    GitCollectionError,
    GitDiffSnapshot,
    UnsupportedFileError,
    collect_git_changes,
    decode_utf8_source,
    read_base_blob,
    read_worktree_regular_file,
)
from src.scanner.project_scanner import ProjectScanner

logger = logging.getLogger(__name__)

_GIT_ERROR_MESSAGES: dict[str, str] = {
    "not_repository": "Target path is not a Git repository root.",
    "invalid_base": "Invalid or ambiguous Git base reference.",
    "git_error": "Git is unavailable or failed while collecting repository changes.",
}


def _git_error_message(code: str) -> str:
    return _GIT_ERROR_MESSAGES.get(code, "Git change collection failed.")


class IncrementalScanner:
    """
    增量扫描器

    复用 git_changes 安全只读收集变更，对 Git 失败统一显式报错而非静默降级为“无改动”。
    """

    def __init__(
        self,
        project_path: str,
        base_ref: str | None = None,
        extra_rule_dirs: list[Path] | None = None,
    ):
        """
        初始化增量扫描器

        Args:
            project_path: 项目根目录路径
            base_ref: Git 基准引用（如 'main', 'HEAD~1', 'abc123'），默认为 None（相对 HEAD 比较工作区）
            extra_rule_dirs: 额外 DSL 规则目录（与 ProjectScanner 一致）
        """
        self.project_path = Path(project_path).resolve()
        if not self.project_path.exists():
            raise ValueError(f"项目路径不存在: {project_path}")

        self.base_ref = base_ref
        self.scanner = ProjectScanner(
            str(self.project_path),
            extra_rule_dirs=extra_rule_dirs,
        )
        self._last_snapshot: GitDiffSnapshot | None = None

    def _collect_snapshot(self) -> GitDiffSnapshot:
        base = self.base_ref if self.base_ref else "HEAD"
        snapshot = collect_git_changes(self.project_path, base=base)
        self._last_snapshot = snapshot
        return snapshot

    def get_changed_files(self) -> set[Path]:
        """
        获取修改或新增的文件列表。

        Git 不可用、非仓库、基准版本无效或命令失败时抛出 GitCollectionError，
        绝不静默返回空集合或回退到全量扫描。

        Returns:
            修改/新增的文件绝对路径集合。
        """
        snapshot = self._collect_snapshot()
        changed_files: set[Path] = set()
        for entry in snapshot.entries:
            if entry.change == "deleted":
                continue
            file_path = (snapshot.repo_root / Path(*entry.path.split("/"))).resolve()
            if file_path.is_file():
                changed_files.add(file_path)
        return changed_files

    def get_changed_lines(self, file_path: Path) -> set[int]:
        """
        获取指定文件相对基准版本的变更行号（1-based），由 Python difflib 计算，
        不再额外调用 `git diff`（避免触发工作区 clean filter）。

        Returns:
            变更行号集合；新增文件或无法做行级对比时返回空集合（保留该文件全部发现）。
        """
        snapshot = self._last_snapshot
        if snapshot is None:
            try:
                snapshot = self._collect_snapshot()
            except GitCollectionError:
                return set()

        try:
            rel_path = file_path.resolve().relative_to(snapshot.repo_root).as_posix()
        except ValueError:
            return set()

        entry = next((item for item in snapshot.entries if item.path == rel_path), None)
        if entry is None or entry.change != "modified":
            return set()
        if entry.base_mode not in REGULAR_FILE_MODES or entry.base_oid is None:
            return set()

        try:
            before_text = decode_utf8_source(read_base_blob(snapshot.repo_root, entry.base_oid))
            after_text = decode_utf8_source(read_worktree_regular_file(snapshot.repo_root, entry.path))
        except (FileReadError, FileEncodingError, UnsupportedFileError):
            return set()

        before_lines = split_source_lines(before_text, normalize_cr=True)
        after_lines = split_source_lines(after_text, normalize_cr=True)
        matcher = difflib.SequenceMatcher(a=before_lines, b=after_lines)
        changed_lines: set[int] = set()
        for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
            if tag in {"replace", "insert"}:
                for line_no in range(j1 + 1, j2 + 1):
                    changed_lines.add(line_no)
        return changed_lines

    def scan_incremental(self, verbose: bool = False) -> dict[str, list[dict]]:
        """
        执行增量扫描。

        Args:
            verbose: 是否显示详细信息

        Returns:
            扫描结果字典
        """
        changed_files = self.get_changed_files()
        with self.scanner.scan_session():
            return self._scan_incremental_impl(changed_files, verbose=verbose)

    def _scan_incremental_impl(
        self,
        changed_files: set[Path],
        *,
        verbose: bool = False,
    ) -> dict[str, list[dict]]:
        """Execute an incremental scan inside the scanner lifecycle."""
        if not changed_files:
            if verbose:
                print("ℹ️  没有检测到修改的文件")
            return {}

        if verbose:
            print(f"📝 检测到 {len(changed_files)} 个修改的文件")
            for f in sorted(changed_files):
                print(f"   - {f.relative_to(self.project_path)}")

        results: dict[str, list[dict]] = {}
        total_files = len(changed_files)

        for idx, file_path in enumerate(sorted(changed_files), 1):
            if verbose:
                print(f"   扫描进度: {idx}/{total_files}")

            if file_path.suffix not in self.scanner.supported_extensions:
                continue

            try:
                findings = self.scanner.scan_file(file_path)
                changed_lines = self.get_changed_lines(file_path)
                if changed_lines:
                    findings = [f for f in findings if f.get("line") in changed_lines]
                if findings:
                    rel_path = str(file_path.relative_to(self.project_path)).replace("\\", "/")
                    results[rel_path] = findings

            except (OSError, UnicodeDecodeError, RuntimeError) as e:
                rel_path = str(file_path.relative_to(self.project_path)).replace("\\", "/")
                self.scanner.scan_stats.execution.note_scan_error(rel_path, str(e))
                if verbose:
                    print(f"⚠️  扫描文件失败 {file_path}: {e}")

        return results

    def scan_with_stats(self, verbose: bool = False) -> tuple[dict[str, list[dict]], dict]:
        """
        执行增量扫描并返回带统一状态模型（status）的统计信息。

        Git 失败时绝不静默返回“无改动”，一律返回 `status="failed"` 与非零 `error_count`。
        """
        start_time = datetime.now()

        try:
            changed_files = self.get_changed_files()
        except GitCollectionError as exc:
            message = _git_error_message(exc.code)
            scan_time = (datetime.now() - start_time).total_seconds()
            stats = {
                "scan_type": "incremental",
                "status": "failed",
                "error": exc.code,
                "error_message": message,
                "base_ref": self.base_ref or "HEAD",
                "changed_files": 0,
                "total_files": 0,
                "scanned_files": 0,
                "files_with_issues": 0,
                "total_issues": 0,
                "scan_time_seconds": scan_time,
                "partial": False,
                "error_count": 1,
                "errors": [
                    {
                        "file": "<git>",
                        "phase": "git",
                        "code": exc.code,
                        "message": message,
                    }
                ],
            }
            return {}, stats

        if not changed_files:
            scan_time = (datetime.now() - start_time).total_seconds()
            stats = {
                "scan_type": "incremental",
                "status": "complete",
                "base_ref": self.base_ref or "HEAD",
                "changed_files": 0,
                "total_files": 0,
                "scanned_files": 0,
                "files_with_issues": 0,
                "total_issues": 0,
                "scan_time_seconds": scan_time,
                "partial": False,
                "error_count": 0,
                "errors": [],
            }
            return {}, stats

        with self.scanner.scan_session():
            results = self._scan_incremental_impl(changed_files, verbose=verbose)
        scan_stats = self.scanner.get_stats()

        total_issues = sum(len(findings) for findings in results.values())
        files_with_issues = len(results)
        scan_time = (datetime.now() - start_time).total_seconds()
        error_count = int(scan_stats.get("error_count", 0) or 0)
        is_partial = bool(scan_stats.get("partial", False) or error_count > 0)

        stats = {
            "scan_type": "incremental",
            "status": "partial" if is_partial else "complete",
            "base_ref": self.base_ref or "HEAD",
            "changed_files": len(changed_files),
            "total_files": len(changed_files),
            "scanned_files": len(changed_files),
            "files_with_issues": files_with_issues,
            "total_issues": total_issues,
            "scan_time_seconds": scan_time,
            "partial": is_partial,
            "error_count": error_count,
            "errors": scan_stats.get("errors", []),
        }

        return results, stats

    def _is_git_repo(self) -> bool:
        """检查是否是 Git 仓库（保留兼容方法）。"""
        git_dir = self.project_path / ".git"
        return git_dir.exists()


def scan_incremental(project_path: str, base_ref: str | None = None, verbose: bool = False) -> dict[str, list[dict]]:
    """便捷函数：执行增量扫描。"""
    scanner = IncrementalScanner(project_path, base_ref=base_ref)
    return scanner.scan_incremental(verbose=verbose)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="增量扫描工具")
    parser.add_argument("project_path", help="项目根目录路径")
    parser.add_argument("--base-ref", help="Git 基准引用（如 main, HEAD~1）", default=None)
    parser.add_argument("--verbose", "-v", action="store_true", help="显示详细信息")

    args = parser.parse_args()

    scanner = IncrementalScanner(args.project_path, base_ref=args.base_ref)
    results, stats = scanner.scan_with_stats(verbose=args.verbose)

    if stats.get("status") == "failed":
        print(
            f"Error: incremental scan failed ({stats.get('error', 'git_error')}): {stats.get('error_message', '')}",
            file=sys.stderr,
        )
        sys.exit(2)

    print("\n" + "=" * 70)
    print("📊 增量扫描统计:")
    print("=" * 70)
    print(f"扫描类型: {stats['scan_type']}")
    print(f"基准引用: {stats['base_ref']}")
    if "changed_files" in stats:
        print(f"修改文件数: {stats['changed_files']}")
    print(f"扫描文件数: {stats['scanned_files']}")
    print(f"有问题文件数: {stats['files_with_issues']}")
    print(f"总问题数: {stats['total_issues']}")
    print(f"扫描耗时: {stats['scan_time_seconds']:.2f} 秒")
    print("=" * 70)
    if stats.get("error_count", 0) > 0:
        sys.exit(2)
    sys.exit(1 if stats["total_issues"] > 0 else 0)
