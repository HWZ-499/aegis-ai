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
    input_bytes: bytes | None = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a read-only Git command without mutating index, invoking fsmonitor, or reading worktree contents."""
    cmd = [
        "git",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotepath=false",
        "-C",
        str(repo_path),
        *args,
    ]
    try:
        return subprocess.run(
            cmd,
            input=input_bytes,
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


@dataclass(frozen=True)
class _BaseTreeEntry:
    """One leaf entry from `git ls-tree -r -l -z <base_commit>`."""

    mode: str
    obj_type: str
    oid: str
    size: int | None = None


@dataclass(frozen=True)
class _WorktreeInspection:
    """Result of safely inspecting a worktree path with `os.lstat` (no symlink traversal)."""

    kind: Literal["missing", "regular", "symlink", "directory", "other", "ancestor_unsupported", "stat_error"]
    mode: str | None = None
    size: int | None = None


_MAX_BATCH_BLOB_BYTES = 1 * 1024 * 1024
_MAX_BATCH_BLOB_COUNT = 128
_STREAM_CHUNK_BYTES = 64 * 1024


def _parse_ls_tree_z(payload: bytes) -> dict[str, _BaseTreeEntry]:
    """Parse `git ls-tree -r -l -z <base_commit>` (or without `-l`) into path -> (mode, type, oid, size)."""
    if not payload:
        return {}

    tokens = payload.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    entries: dict[str, _BaseTreeEntry] = {}
    for record in tokens:
        if not record:
            continue
        meta_bytes, sep, path_bytes = record.partition(b"\t")
        if not sep:
            raise GitCollectionError("git_error")
        try:
            meta_parts = meta_bytes.decode("ascii", errors="strict").split()
        except UnicodeDecodeError as exc:
            raise GitCollectionError("git_error") from exc
        if len(meta_parts) not in {3, 4}:
            raise GitCollectionError("git_error")
        mode, obj_type, oid = meta_parts[0], meta_parts[1], meta_parts[2]
        size: int | None = None
        if len(meta_parts) == 4 and meta_parts[3] != "-":
            try:
                size = int(meta_parts[3])
            except ValueError as exc:
                raise GitCollectionError("git_error") from exc
        if not mode or not oid or _ZERO_OID_RE.fullmatch(oid):
            raise GitCollectionError("git_error")
        rel_path = _normalize_git_rel_path(path_bytes)
        entries[rel_path] = _BaseTreeEntry(mode=mode, obj_type=obj_type, oid=oid, size=size)
    return entries


def _parse_ls_files_skip_worktree_z(payload: bytes) -> set[str]:
    """Parse `git ls-files -v -z` output to collect paths with the skip-worktree (`S`) flag."""
    if not payload:
        return set()

    tokens = payload.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    skipped: set[str] = set()
    for record in tokens:
        if len(record) < 3 or record[1:2] != b" ":
            continue
        tag = record[0:1]
        if tag == b"S":
            rel_path = _normalize_git_rel_path(record[2:])
            skipped.add(rel_path)
    return skipped


def _parse_ls_files_stage_z(payload: bytes) -> dict[str, tuple[str, str]]:
    """Parse `git ls-files --stage -z` output into path -> (mode, oid) without touching worktree content."""
    if not payload:
        return {}

    tokens = payload.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    entries: dict[str, tuple[str, str]] = {}
    stages: dict[str, str] = {}
    for record in tokens:
        if not record:
            continue
        meta_bytes, sep, path_bytes = record.partition(b"\t")
        if not sep:
            raise GitCollectionError("git_error")
        try:
            meta_parts = meta_bytes.decode("ascii", errors="strict").split(" ")
        except UnicodeDecodeError as exc:
            raise GitCollectionError("git_error") from exc
        if len(meta_parts) != 3:
            raise GitCollectionError("git_error")
        mode, oid, stage = meta_parts
        rel_path = _normalize_git_rel_path(path_bytes)
        # Prefer stage 0 (normal entry) over conflict stages when multiple entries share a path.
        if rel_path not in entries or (stages.get(rel_path) != "0" and stage == "0"):
            entries[rel_path] = (mode, oid)
            stages[rel_path] = stage
    return entries


def _read_base_blobs_batch(repo_root: Path, oids: Sequence[str]) -> dict[str, bytes]:
    """Read raw base blobs in batch via `git cat-file --batch` (no filters, no textconv)."""
    unique_oids = list(dict.fromkeys(oids))
    if not unique_oids:
        return {}

    stdin_payload = "".join(f"{oid}\n" for oid in unique_oids).encode("ascii")
    proc = _run_git(repo_root, ["cat-file", "--batch"], input_bytes=stdin_payload)
    if proc.returncode != 0:
        raise GitCollectionError("git_error")

    data = proc.stdout
    pos = 0
    blobs: dict[str, bytes] = {}
    for req_oid in unique_oids:
        nl = data.find(b"\n", pos)
        if nl == -1:
            raise GitCollectionError("git_error")
        header_bytes = data[pos:nl]
        pos = nl + 1
        try:
            header_parts = header_bytes.decode("ascii", errors="strict").split(" ")
        except UnicodeDecodeError as exc:
            raise GitCollectionError("git_error") from exc
        if len(header_parts) != 3:
            raise GitCollectionError("git_error")
        _resp_oid, _obj_type, raw_size = header_parts
        try:
            size = int(raw_size)
        except ValueError as exc:
            raise GitCollectionError("git_error") from exc
        if size < 0 or pos + size >= len(data):
            raise GitCollectionError("git_error")
        content = data[pos : pos + size]
        pos += size
        if data[pos : pos + 1] != b"\n":
            raise GitCollectionError("git_error")
        pos += 1
        blobs[req_oid] = content

    return blobs


def _parse_untracked_z(payload: bytes) -> dict[str, bool]:
    """Parse `git ls-files -z -o --exclude-standard` output into path -> is_directory_marker."""
    if not payload:
        return {}

    tokens = payload.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    out: dict[str, bool] = {}
    for raw in tokens:
        if not raw:
            continue
        is_dir_marker = raw.endswith(b"/")
        rel_path = _normalize_git_rel_path(raw)
        out[rel_path] = is_dir_marker
    return out


def _inspect_worktree_path(repo_root: Path, rel_path: str) -> _WorktreeInspection:
    """Inspect *rel_path* inside *repo_root* using `os.lstat` without following any symlink or junction."""
    if not _SAFE_REL_PATH_RE.fullmatch(rel_path):
        return _WorktreeInspection(kind="ancestor_unsupported")

    parts = rel_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return _WorktreeInspection(kind="ancestor_unsupported")

    current = repo_root
    is_junction = getattr(os.path, "isjunction", None)
    for part in parts[:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return _WorktreeInspection(kind="missing")
        except NotADirectoryError:
            return _WorktreeInspection(kind="ancestor_unsupported")
        except OSError:
            return _WorktreeInspection(kind="stat_error")
        if stat.S_ISLNK(st.st_mode) or (callable(is_junction) and is_junction(current)) or not stat.S_ISDIR(st.st_mode):
            return _WorktreeInspection(kind="ancestor_unsupported")

    target = current / parts[-1]
    try:
        target_stat = os.lstat(target)
    except FileNotFoundError:
        return _WorktreeInspection(kind="missing")
    except OSError:
        return _WorktreeInspection(kind="stat_error")

    if stat.S_ISLNK(target_stat.st_mode) or (callable(is_junction) and is_junction(target)):
        return _WorktreeInspection(kind="symlink", mode="120000")
    if stat.S_ISDIR(target_stat.st_mode):
        return _WorktreeInspection(kind="directory", mode="040000")
    if stat.S_ISREG(target_stat.st_mode):
        disk_mode = "100755" if (os.name != "nt" and bool(target_stat.st_mode & 0o111)) else "100644"
        return _WorktreeInspection(kind="regular", mode=disk_mode, size=int(target_stat.st_size))
    return _WorktreeInspection(kind="other", mode=None)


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


def _open_worktree_regular_file_fd(repo_root: Path, rel_path: str) -> int:
    """Safely open a regular worktree file without following symlinks and return its OS file descriptor."""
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

    return fd


def _stream_compare_worktree_and_blob(repo_root: Path, rel_path: str, oid: str, timeout: float = 30.0) -> bool:
    """Stream-compare a large regular worktree file against a Git blob in bounded 64 KiB chunks."""
    fd = _open_worktree_regular_file_fd(repo_root, rel_path)
    cmd = [
        "git",
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.quotepath=false",
        "-C",
        str(repo_root),
        "cat-file",
        "blob",
        oid,
    ]
    try:
        proc = subprocess.Popen(
            cmd,
            env=_build_git_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    except (FileNotFoundError, OSError) as exc:
        os.close(fd)
        raise GitCollectionError("git_error") from exc

    equal = True
    try:
        assert proc.stdout is not None
        with os.fdopen(fd, "rb") as disk_handle:
            while True:
                disk_chunk = disk_handle.read(_STREAM_CHUNK_BYTES)
                blob_chunk = proc.stdout.read(len(disk_chunk) if disk_chunk else _STREAM_CHUNK_BYTES)
                while len(blob_chunk) < len(disk_chunk):
                    more = proc.stdout.read(len(disk_chunk) - len(blob_chunk))
                    if not more:
                        break
                    blob_chunk += more
                if disk_chunk != blob_chunk:
                    equal = False
                    break
                if not disk_chunk:
                    break
        if not equal:
            proc.terminate()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise GitCollectionError("git_error") from exc
        if equal and proc.returncode != 0:
            raise GitCollectionError("git_error")
    except OSError as exc:
        proc.kill()
        proc.wait()
        raise FileReadError("stream compare failed") from exc
    finally:
        if proc.stdout is not None:
            proc.stdout.close()
        if proc.stderr is not None:
            proc.stderr.close()
    return equal


def collect_git_changes(repo: str | Path, base: str = "HEAD") -> GitDiffSnapshot:
    """Collect deduplicated changes between *base* commit and current working tree on disk.

    Never lets Git read working-tree file contents (avoiding `.gitattributes` clean filters).
    Base-side blobs are read via `git ls-tree -r -l -z` + bounded/streamed `git cat-file`;
    worktree paths come from `git ls-files` (preserving sparse-checkout skip-worktree bits)
    and independent `os.lstat` checks for every baseline path, with file contents read directly
    in Python without following symlinks.
    """
    repo_root = validate_repo_root(repo)
    base_commit = resolve_base_commit(repo_root, base)

    ls_tree_proc = _run_git(repo_root, ["ls-tree", "-r", "-l", "-z", base_commit])
    if ls_tree_proc.returncode != 0:
        raise GitCollectionError("git_error")

    tracked_proc = _run_git(repo_root, ["ls-files", "--stage", "-z"])
    if tracked_proc.returncode != 0:
        raise GitCollectionError("git_error")

    flags_proc = _run_git(repo_root, ["ls-files", "-v", "-z"])
    if flags_proc.returncode != 0:
        raise GitCollectionError("git_error")

    untracked_proc = _run_git(repo_root, ["ls-files", "-z", "-o", "--exclude-standard"])
    if untracked_proc.returncode != 0:
        raise GitCollectionError("git_error")

    base_entries = _parse_ls_tree_z(ls_tree_proc.stdout)
    tracked_entries = _parse_ls_files_stage_z(tracked_proc.stdout)
    skip_worktree_paths = _parse_ls_files_skip_worktree_z(flags_proc.stdout)
    untracked_entries = _parse_untracked_z(untracked_proc.stdout)

    all_paths = sorted(set(base_entries) | set(tracked_entries) | set(untracked_entries))
    inspections: dict[str, _WorktreeInspection] = {
        rel_path: _inspect_worktree_path(repo_root, rel_path) for rel_path in all_paths
    }

    # Partition baseline paths that require content comparison into bounded small batches vs streaming large files.
    small_compare_paths: list[tuple[str, str, int]] = []
    large_compare_paths: set[str] = set()
    for rel_path, tree_entry in base_entries.items():
        wt = inspections[rel_path]
        if tree_entry.obj_type != "blob":
            continue
        if tree_entry.mode in REGULAR_FILE_MODES and wt.kind == "regular":
            mode_matches = os.name == "nt" or wt.mode == tree_entry.mode
            if not mode_matches:
                continue
            if tree_entry.size is not None and wt.size is not None and wt.size != tree_entry.size:
                continue
            est_size = tree_entry.size if tree_entry.size is not None else (wt.size or 0)
            if est_size > _MAX_BATCH_BLOB_BYTES:
                large_compare_paths.add(rel_path)
            else:
                small_compare_paths.append((rel_path, tree_entry.oid, est_size))
        elif tree_entry.mode == "120000" and wt.kind in {"symlink", "regular"}:
            small_compare_paths.append((rel_path, tree_entry.oid, tree_entry.size or 0))

    # Compare small candidates in memory-bounded batches so peak memory stays <= _MAX_BATCH_BLOB_BYTES.
    content_matches: dict[str, bool] = {}
    batch_items: list[tuple[str, str]] = []
    batch_bytes = 0

    def _flush_small_batch() -> None:
        nonlocal batch_items, batch_bytes
        if not batch_items:
            return
        blobs = _read_base_blobs_batch(repo_root, [oid for _, oid in batch_items])
        for path_item, oid_item in batch_items:
            wt_item = inspections[path_item]
            base_item = base_entries[path_item]
            if wt_item.kind == "regular":
                try:
                    disk_bytes = read_worktree_regular_file(repo_root, path_item)
                except (UnsupportedFileError, FileReadError):
                    content_matches[path_item] = False
                else:
                    content_matches[path_item] = disk_bytes == blobs[oid_item]
            elif wt_item.kind == "symlink" and base_item.mode == "120000":
                try:
                    link_target = os.fsencode(os.readlink(repo_root / Path(*path_item.split("/"))))
                except OSError:
                    content_matches[path_item] = False
                else:
                    content_matches[path_item] = link_target == blobs[oid_item]
        batch_items = []
        batch_bytes = 0

    for rel_path, oid, est_size in small_compare_paths:
        if batch_items and (
            batch_bytes + est_size > _MAX_BATCH_BLOB_BYTES or len(batch_items) >= _MAX_BATCH_BLOB_COUNT
        ):
            _flush_small_batch()
        batch_items.append((rel_path, oid))
        batch_bytes += est_size
    _flush_small_batch()

    # Stream-compare large files (> _MAX_BATCH_BLOB_BYTES) one by one in bounded 64 KiB chunks.
    for rel_path in sorted(large_compare_paths):
        try:
            content_matches[rel_path] = _stream_compare_worktree_and_blob(
                repo_root, rel_path, base_entries[rel_path].oid
            )
        except (UnsupportedFileError, FileReadError):
            content_matches[rel_path] = False

    entries: list[GitChangeEntry] = []
    for rel_path in all_paths:
        base_entry: _BaseTreeEntry | None = base_entries.get(rel_path)
        tracked_entry = tracked_entries.get(rel_path)
        is_untracked_dir_marker = untracked_entries.get(rel_path, False)
        wt = inspections[rel_path]

        if base_entry is None:
            tracked_mode = tracked_entry[0] if tracked_entry is not None else None
            if wt.kind == "missing":
                if tracked_mode == "160000":
                    entries.append(
                        GitChangeEntry(
                            path=rel_path,
                            change="added",
                            base_mode=None,
                            base_oid=None,
                            worktree_mode="160000",
                        )
                    )
                # Absent in both base_commit and worktree (e.g., staged-added then unlinked).
                continue

            if wt.kind == "directory":
                worktree_mode = "160000" if (tracked_mode == "160000" or is_untracked_dir_marker) else "040000"
            elif wt.kind == "ancestor_unsupported":
                worktree_mode = None
            else:
                worktree_mode = wt.mode

            entries.append(
                GitChangeEntry(
                    path=rel_path,
                    change="added",
                    base_mode=None,
                    base_oid=None,
                    worktree_mode=worktree_mode,
                )
            )
            continue

        # Path existed in base_commit: reconcile against actual disk state independently of ignore rules,
        # while preserving sparse-checkout skip-worktree exclusions.
        if wt.kind in {"missing", "ancestor_unsupported"}:
            if (
                wt.kind == "missing"
                and rel_path in skip_worktree_paths
                and tracked_entry == (base_entry.mode, base_entry.oid)
            ):
                continue
            entries.append(
                GitChangeEntry(
                    path=rel_path,
                    change="deleted",
                    base_mode=base_entry.mode,
                    base_oid=base_entry.oid,
                    worktree_mode=None,
                )
            )
            continue

        if wt.kind == "regular":
            if base_entry.mode in REGULAR_FILE_MODES:
                if content_matches.get(rel_path, False):
                    continue

                entries.append(
                    GitChangeEntry(
                        path=rel_path,
                        change="modified",
                        base_mode=base_entry.mode,
                        base_oid=base_entry.oid,
                        worktree_mode=wt.mode,
                    )
                )
                continue

            if base_entry.mode == "120000" and os.name == "nt":
                # With core.symlinks=false on Windows, Git checks out symlink blobs as regular text files.
                if content_matches.get(rel_path, False):
                    continue

            entries.append(
                GitChangeEntry(
                    path=rel_path,
                    change="modified",
                    base_mode=base_entry.mode,
                    base_oid=base_entry.oid,
                    worktree_mode=wt.mode,
                )
            )
            continue

        if wt.kind == "symlink":
            if base_entry.mode == "120000" and content_matches.get(rel_path, False):
                continue
            entries.append(
                GitChangeEntry(
                    path=rel_path,
                    change="modified",
                    base_mode=base_entry.mode,
                    base_oid=base_entry.oid,
                    worktree_mode="120000",
                )
            )
            continue

        if wt.kind == "directory":
            if base_entry.mode == "160000":
                if tracked_entry == ("160000", base_entry.oid):
                    continue
                entries.append(
                    GitChangeEntry(
                        path=rel_path,
                        change="modified",
                        base_mode=base_entry.mode,
                        base_oid=base_entry.oid,
                        worktree_mode="160000",
                    )
                )
                continue

            tracked_mode = tracked_entry[0] if tracked_entry is not None else None
            worktree_mode = "160000" if (tracked_mode == "160000" or is_untracked_dir_marker) else "040000"
            entries.append(
                GitChangeEntry(
                    path=rel_path,
                    change="modified",
                    base_mode=base_entry.mode,
                    base_oid=base_entry.oid,
                    worktree_mode=worktree_mode,
                )
            )
            continue

        # `other` (FIFO/device/socket) or `stat_error`
        entries.append(
            GitChangeEntry(
                path=rel_path,
                change="modified",
                base_mode=base_entry.mode,
                base_oid=base_entry.oid,
                worktree_mode=None,
            )
        )

    return GitDiffSnapshot(repo_root=repo_root, base_commit=base_commit, entries=tuple(entries))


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
    fd = _open_worktree_regular_file_fd(repo_root, rel_path)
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
