"""Read-only Git comparison target resolution and change collection for P1 scan_changes."""

from __future__ import annotations

import errno
import os
import re
import stat
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

GitErrorCode = Literal["not_repository", "invalid_base", "git_error"]
ChangeKind = Literal["added", "modified", "deleted"]

REGULAR_FILE_MODES: frozenset[str] = frozenset({"100644", "100755"})

_COMMIT_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_HEX_PREFIX_RE = re.compile(r"^[0-9a-fA-F]{4,64}$")
_SAFE_REL_PATH_RE = re.compile(r"^(?!/)(?![A-Za-z]:)(?!.*\\)(?!.*(?:^|/)\.\.(?:/|$)).+$")
_ZERO_OID_RE = re.compile(r"^0+$")

_TOP_LEVEL_GIT_REFS: frozenset[str] = frozenset(
    {
        "HEAD",
        "FETCH_HEAD",
        "ORIG_HEAD",
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_HEAD",
    }
)

_NOT_REPO_MARKERS = (
    "not a git repository",
    "must be run in a work tree",
)
_INVALID_BASE_MARKERS = (
    "needed a single revision",
    "not a valid object name",
    "bad revision",
    "ambiguous argument",
    "is ambiguous",
    "invalid object name",
    "unknown revision",
    "bad object",
)


class GitCollectionError(Exception):
    """Sanitized repository-level Git failure with a contract error code."""

    def __init__(self, code: GitErrorCode) -> None:
        super().__init__(code)
        self.code: GitErrorCode = code


class UnsupportedFileError(Exception):
    """Raised when a target path is a symlink, directory, submodule, or other non-regular file."""


class FileReadError(Exception):
    """Raised when a file or Git blob cannot be read."""


class FileEncodingError(Exception):
    """Raised when file content is not valid UTF-8 (with optional UTF-8 BOM)."""


@dataclass(frozen=True)
class GitChangeEntry:
    """One deduplicated repository-relative path that differs between base_commit and worktree."""

    path: str
    change: ChangeKind
    base_mode: str | None
    base_oid: str | None
    worktree_mode: str | None


@dataclass(frozen=True)
class GitDiffSnapshot:
    """Validated Git worktree root, resolved base commit SHA, and deduplicated changes."""

    repo_root: Path
    base_commit: str
    entries: tuple[GitChangeEntry, ...]


def is_python_path(rel_path: str) -> bool:
    """Return True if the repository-relative path refers to a Python (.py) path."""
    return PurePosixPath(rel_path).suffix.lower() == ".py"


def _build_git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _run_git(
    repo_path: Path,
    args: Sequence[str],
    *,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a read-only Git command without mutating index or user config."""
    cmd = [
        "git",
        "--no-optional-locks",
        "-c",
        "core.quotepath=false",
        "-C",
        str(repo_path),
        *args,
    ]
    try:
        return subprocess.run(
            cmd,
            env=_build_git_env(),
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        raise GitCollectionError("git_error") from exc


def validate_repo_root(repo: str | Path) -> Path:
    """Validate that *repo* is the exact root directory of a local Git working tree."""
    try:
        raw_path = Path(repo)
    except (TypeError, ValueError) as exc:
        raise GitCollectionError("not_repository") from exc

    try:
        if not raw_path.exists() or not raw_path.is_dir():
            raise GitCollectionError("not_repository")
        repo_root = raw_path.resolve()
    except OSError as exc:
        raise GitCollectionError("not_repository") from exc

    proc = _run_git(repo_root, ["rev-parse", "--is-inside-work-tree", "--show-toplevel"])
    if proc.returncode != 0:
        stderr_lower = proc.stderr.decode("utf-8", errors="replace").lower()
        if any(marker in stderr_lower for marker in _NOT_REPO_MARKERS):
            raise GitCollectionError("not_repository")
        raise GitCollectionError("git_error")

    raw_lines = proc.stdout.decode("utf-8", errors="strict").splitlines()
    if len(raw_lines) < 2 or raw_lines[0].lower() != "true" or not raw_lines[1]:
        raise GitCollectionError("not_repository")

    try:
        toplevel = Path(raw_lines[1]).resolve()
        if not os.path.samefile(toplevel, repo_root):
            # Reject subdirectories of a parent Git repository.
            raise GitCollectionError("not_repository")
    except OSError as exc:
        raise GitCollectionError("not_repository") from exc

    return repo_root


def _split_rev_ref_and_suffix(base: str) -> tuple[str, str]:
    """Split a Git revision expression into its leading ref/object part and suffix operators."""
    cut = len(base)
    for marker in ("~", "^", "@{", ":"):
        pos = base.find(marker)
        if pos != -1 and pos < cut:
            cut = pos
    return base[:cut], base[cut:]


def _resolve_single_commit_candidate(repo_root: Path, rev_expr: str) -> str | None:
    """Resolve one explicit revision candidate to a full commit SHA, or None if it is not a valid commit."""
    proc = _run_git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{rev_expr}^{{commit}}"])
    if proc.returncode != 0:
        stderr_lower = proc.stderr.decode("utf-8", errors="replace").lower()
        if any(marker in stderr_lower for marker in _INVALID_BASE_MARKERS):
            return None
        raise GitCollectionError("git_error")

    lines = [line.strip() for line in proc.stdout.decode("ascii", errors="replace").splitlines() if line.strip()]
    if len(lines) != 1 or not _COMMIT_SHA_RE.fullmatch(lines[0]):
        return None
    return lines[0]


def _check_short_ref_ambiguity(repo_root: Path, base: str) -> None:
    """Reject ambiguous short ref names that resolve to different commits across Git ref namespaces.

    Uses `for-each-ref` and explicit per-candidate resolution so ambiguity detection works
    identically even when `core.warnAmbiguousRefs=false` or in non-English locales.
    """
    ref_part, suffix = _split_rev_ref_and_suffix(base)
    if not ref_part or ref_part.startswith("refs/") or ref_part.startswith("-"):
        return

    candidate_refs = {
        f"refs/{ref_part}",
        f"refs/tags/{ref_part}",
        f"refs/heads/{ref_part}",
        f"refs/remotes/{ref_part}",
        f"refs/remotes/{ref_part}/HEAD",
    }
    proc = _run_git(repo_root, ["for-each-ref", "--format=%(refname)", *sorted(candidate_refs)])
    if proc.returncode != 0:
        raise GitCollectionError("git_error")

    matched_refs = [
        line for line in proc.stdout.decode("utf-8", errors="strict").splitlines() if line in candidate_refs
    ]
    if not matched_refs:
        return

    interpretations: list[str] = list(matched_refs)
    if ref_part in _TOP_LEVEL_GIT_REFS:
        interpretations.append(ref_part)

    if _HEX_PREFIX_RE.fullmatch(ref_part):
        disambig = _run_git(repo_root, ["rev-parse", f"--disambiguate={ref_part}"])
        if disambig.returncode == 0:
            for oid in disambig.stdout.decode("ascii", errors="replace").splitlines():
                oid = oid.strip()
                if _COMMIT_SHA_RE.fullmatch(oid):
                    interpretations.append(oid)

    if len(interpretations) < 2:
        return

    resolved_commits: set[str] = set()
    had_non_commit = False
    for candidate in interpretations:
        sha = _resolve_single_commit_candidate(repo_root, f"{candidate}{suffix}")
        if sha is None:
            had_non_commit = True
        else:
            resolved_commits.add(sha)

    if len(resolved_commits) > 1 or (resolved_commits and had_non_commit):
        raise GitCollectionError("invalid_base")


def resolve_base_commit(repo_root: Path, base: str = "HEAD") -> str:
    """Resolve *base* to a unique full commit SHA (40 or 64 lowercase hex chars)."""
    if not isinstance(base, str) or not base.strip() or "\x00" in base or "\n" in base or "\r" in base:
        raise GitCollectionError("invalid_base")

    _check_short_ref_ambiguity(repo_root, base)

    proc = _run_git(repo_root, ["rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"])
    if proc.returncode != 0:
        stderr_lower = proc.stderr.decode("utf-8", errors="replace").lower()
        if any(marker in stderr_lower for marker in _INVALID_BASE_MARKERS):
            raise GitCollectionError("invalid_base")
        raise GitCollectionError("git_error")

    lines = [line.strip() for line in proc.stdout.decode("ascii", errors="replace").splitlines() if line.strip()]
    if len(lines) != 1 or not _COMMIT_SHA_RE.fullmatch(lines[0]):
        raise GitCollectionError("invalid_base")

    return lines[0]


def _normalize_git_rel_path(raw_path: bytes) -> str:
    """Decode and validate a NUL-delimited Git repository-relative path."""
    try:
        text = raw_path.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise GitCollectionError("git_error") from exc

    # Nested git repositories may be reported with a trailing slash by ls-files.
    cleaned = text.rstrip("/")
    if not cleaned or not _SAFE_REL_PATH_RE.fullmatch(cleaned):
        raise GitCollectionError("git_error")
    return cleaned


def _parse_raw_diff_z(payload: bytes) -> dict[str, GitChangeEntry]:
    """Parse `git diff --no-renames --raw -z --no-abbrev <base>` output."""
    if not payload:
        return {}

    tokens = payload.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    entries: dict[str, GitChangeEntry] = {}
    idx = 0
    while idx < len(tokens):
        header_bytes = tokens[idx]
        idx += 1
        if not header_bytes:
            continue
        if not header_bytes.startswith(b":") or idx >= len(tokens):
            raise GitCollectionError("git_error")

        path_bytes = tokens[idx]
        idx += 1

        header = header_bytes[1:].decode("ascii", errors="strict")
        parts = header.split(" ")
        if len(parts) != 5:
            raise GitCollectionError("git_error")

        old_mode, new_mode, old_oid, _new_oid, raw_status = parts
        status_char = raw_status[:1]
        if status_char in {"R", "C"}:
            # Should not happen with --no-renames, but guard protocol parsing.
            raise GitCollectionError("git_error")

        rel_path = _normalize_git_rel_path(path_bytes)
        base_mode = None if old_mode == "000000" else old_mode
        base_oid = None if _ZERO_OID_RE.fullmatch(old_oid) else old_oid
        worktree_mode = None if new_mode == "000000" else new_mode

        if status_char == "A":
            change: ChangeKind = "added"
        elif status_char == "D":
            change = "deleted"
        elif status_char in {"M", "T", "U"}:
            change = "modified"
        else:
            raise GitCollectionError("git_error")

        entries[rel_path] = GitChangeEntry(
            path=rel_path,
            change=change,
            base_mode=base_mode,
            base_oid=base_oid,
            worktree_mode=worktree_mode,
        )

    return entries


def _parse_untracked_z(payload: bytes) -> list[tuple[str, bool]]:
    """Parse `git ls-files --others --exclude-standard -z` output.

    Returns a list of `(rel_path, is_directory_marker)` tuples.
    """
    if not payload:
        return []

    tokens = payload.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    out: list[tuple[str, bool]] = []
    for raw in tokens:
        if not raw:
            continue
        is_dir_marker = raw.endswith(b"/")
        rel_path = _normalize_git_rel_path(raw)
        out.append((rel_path, is_dir_marker))
    return out


def _worktree_path_exists_lstat(repo_root: Path, rel_path: str) -> bool:
    """Return True if *rel_path* exists in the worktree (without following a final symlink)."""
    parts = rel_path.split("/")
    current = repo_root
    for part in parts[:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
    try:
        os.lstat(current / parts[-1])
        return True
    except OSError:
        return False


def _worktree_regular_file_matches_base(
    repo_root: Path,
    rel_path: str,
    base_mode: str | None,
    base_oid: str,
) -> bool:
    """Return True if *rel_path* on disk is a regular file matching *base_oid* (and POSIX mode)."""
    if base_mode not in REGULAR_FILE_MODES:
        return False
    try:
        disk_bytes = read_worktree_regular_file(repo_root, rel_path)
    except (UnsupportedFileError, FileReadError):
        return False

    if os.name != "nt":
        try:
            st = os.lstat(repo_root / Path(*rel_path.split("/")))
        except OSError:
            return False
        disk_mode = "100755" if bool(st.st_mode & 0o111) else "100644"
        if disk_mode != base_mode:
            return False

    try:
        base_bytes = read_base_blob(repo_root, base_oid)
    except FileReadError:
        return False
    return disk_bytes == base_bytes


def verify_deleted_path_ancestors(repo_root: Path, rel_path: str) -> None:
    """Verify that a deleted path's ancestor directories were not replaced by symlinks or non-dirs.

    Raises:
        UnsupportedFileError: If an ancestor path component is a symlink, junction, or non-directory.
        FileReadError: If an ancestor cannot be inspected due to an OS permission/IO error.
    """
    if not _SAFE_REL_PATH_RE.fullmatch(rel_path):
        raise UnsupportedFileError("unsafe relative path")

    parts = rel_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise UnsupportedFileError("unsafe relative path")

    resolved_root = repo_root.resolve()
    current = resolved_root
    is_junction = getattr(os.path, "isjunction", None)
    for part in parts[:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            # Ancestor directory genuinely does not exist -> deletion is verifiable.
            return
        except OSError as exc:
            raise FileReadError("ancestor stat failed") from exc
        if stat.S_ISLNK(st.st_mode) or (callable(is_junction) and is_junction(current)) or not stat.S_ISDIR(st.st_mode):
            raise UnsupportedFileError("symlink or non-directory ancestor")


def collect_git_changes(repo: str | Path, base: str = "HEAD") -> GitDiffSnapshot:
    """Collect deduplicated changes between *base* commit and current working tree on disk."""
    repo_root = validate_repo_root(repo)
    base_commit = resolve_base_commit(repo_root, base)

    diff_proc = _run_git(
        repo_root,
        ["diff", "--no-renames", "--raw", "-z", "--no-abbrev", base_commit],
    )
    if diff_proc.returncode != 0:
        raise GitCollectionError("git_error")

    untracked_proc = _run_git(
        repo_root,
        ["ls-files", "--others", "--exclude-standard", "-z"],
    )
    if untracked_proc.returncode != 0:
        raise GitCollectionError("git_error")

    entries = _parse_raw_diff_z(diff_proc.stdout)
    untracked = _parse_untracked_z(untracked_proc.stdout)

    # Drop staged-added regular files that were subsequently deleted from disk (absent on both sides).
    for rel_path, entry in list(entries.items()):
        if (
            entry.change == "added"
            and entry.base_oid is None
            and entry.worktree_mode in REGULAR_FILE_MODES
            and not _worktree_path_exists_lstat(repo_root, rel_path)
        ):
            del entries[rel_path]

    # Merge untracked non-ignored files.
    for rel_path, is_dir_marker in untracked:
        worktree_mode = "160000" if is_dir_marker else None
        existing = entries.get(rel_path)
        if existing is None:
            entries[rel_path] = GitChangeEntry(
                path=rel_path,
                change="added",
                base_mode=None,
                base_oid=None,
                worktree_mode=worktree_mode,
            )
        elif existing.change == "deleted" and existing.base_oid is not None:
            # Existed in base_commit, removed from index, and present on disk.
            # If the disk file is a regular file with identical content/mode, there is no net diff.
            if not is_dir_marker and _worktree_regular_file_matches_base(
                repo_root,
                rel_path,
                existing.base_mode,
                existing.base_oid,
            ):
                del entries[rel_path]
            else:
                entries[rel_path] = GitChangeEntry(
                    path=rel_path,
                    change="modified",
                    base_mode=existing.base_mode,
                    base_oid=existing.base_oid,
                    worktree_mode=worktree_mode,
                )

    ordered = tuple(entries[key] for key in sorted(entries))
    return GitDiffSnapshot(repo_root=repo_root, base_commit=base_commit, entries=ordered)


def read_base_blob(repo_root: Path, oid: str) -> bytes:
    """Read raw bytes of a blob object from the Git object database."""
    try:
        proc = _run_git(repo_root, ["cat-file", "blob", oid])
    except GitCollectionError as exc:
        raise FileReadError("git blob read failed") from exc
    if proc.returncode != 0:
        raise FileReadError("git blob read failed")
    return proc.stdout


def read_worktree_regular_file(repo_root: Path, rel_path: str) -> bytes:
    """Read raw bytes of a regular file inside *repo_root* without following any symlinks."""
    if not _SAFE_REL_PATH_RE.fullmatch(rel_path):
        raise UnsupportedFileError("unsafe relative path")

    parts = rel_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise UnsupportedFileError("unsafe relative path")

    resolved_root = repo_root.resolve()
    current = resolved_root
    is_junction = getattr(os.path, "isjunction", None)
    for part in parts[:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except OSError as exc:
            raise FileReadError("parent stat failed") from exc
        if stat.S_ISLNK(st.st_mode) or (callable(is_junction) and is_junction(current)) or not stat.S_ISDIR(st.st_mode):
            raise UnsupportedFileError("non-directory or symlink parent")

    target = current / parts[-1]
    try:
        target_stat = os.lstat(target)
    except OSError as exc:
        raise FileReadError("target stat failed") from exc

    if stat.S_ISLNK(target_stat.st_mode) or (callable(is_junction) and is_junction(target)):
        raise UnsupportedFileError("symlink target")
    if not stat.S_ISREG(target_stat.st_mode):
        raise UnsupportedFileError("non-regular target")

    try:
        resolved_parent = target.parent.resolve()
        if not resolved_parent.is_relative_to(resolved_root):
            raise UnsupportedFileError("path escapes repository")
    except OSError as exc:
        raise FileReadError("parent resolve failed") from exc

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsupportedFileError("symlink target") from exc
        raise FileReadError("file open failed") from exc

    try:
        fd_stat = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        raise FileReadError("file fstat failed") from exc

    if not stat.S_ISREG(fd_stat.st_mode):
        os.close(fd)
        raise UnsupportedFileError("non-regular target")

    try:
        with os.fdopen(fd, "rb") as handle:
            return handle.read()
    except OSError as exc:
        raise FileReadError("file read failed") from exc


def decode_utf8_source(data: bytes) -> str:
    """Decode strict UTF-8 bytes, accepting an optional UTF-8 BOM."""
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise FileEncodingError("invalid utf-8") from exc


__all__ = [
    "ChangeKind",
    "FileEncodingError",
    "FileReadError",
    "GitChangeEntry",
    "GitCollectionError",
    "GitDiffSnapshot",
    "GitErrorCode",
    "REGULAR_FILE_MODES",
    "UnsupportedFileError",
    "collect_git_changes",
    "decode_utf8_source",
    "is_python_path",
    "read_base_blob",
    "read_worktree_regular_file",
    "resolve_base_commit",
    "validate_repo_root",
    "verify_deleted_path_ancestors",
]
