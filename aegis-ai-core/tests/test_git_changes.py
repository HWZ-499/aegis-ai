"""M1 tests: Git comparison target resolution, change collection, and safe read-only access."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from src.scanner.git_changes import (
    FileEncodingError,
    GitCollectionError,
    UnsupportedFileError,
    collect_git_changes,
    decode_utf8_source,
    read_base_blob,
    read_worktree_regular_file,
)


def _git(repo: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_CEILING_DIRECTORIES=str(repo.parent),
    )
    proc = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        check=True,
        timeout=15,
    )
    return proc.stdout.decode("utf-8").strip()


def _init_repo(repo: Path, files: dict[str, str | bytes]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "initial")
    return _git(repo, "rev-parse", "HEAD")


def test_m1_clean_repo_returns_empty_entries_and_preserves_index(tmp_path: Path) -> None:
    repo = tmp_path / "working copy"
    sha = _init_repo(repo, {"app/settings.py": "mode = 'ok'\n"})
    index_before = (repo / ".git" / "index").read_bytes()

    snapshot = collect_git_changes(repo, "HEAD")

    assert snapshot.base_commit == sha
    assert snapshot.entries == ()
    assert (repo / ".git" / "index").read_bytes() == index_before


def test_m1_rejects_non_repo_and_subdirectory_of_parent_repo(tmp_path: Path) -> None:
    non_repo = tmp_path / "not a repo"
    non_repo.mkdir()
    with pytest.raises(GitCollectionError) as non_repo_err:
        collect_git_changes(non_repo)
    assert non_repo_err.value.code == "not_repository"

    parent_repo = tmp_path / "parent"
    _init_repo(parent_repo, {"sub/app.py": "x = 1\n"})
    with pytest.raises(GitCollectionError) as subdir_err:
        collect_git_changes(parent_repo / "sub")
    assert subdir_err.value.code == "not_repository"


def test_m1_invalid_base_ref_fails_explicitly(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo, {"app/settings.py": "x = 1\n"})

    with pytest.raises(GitCollectionError) as err:
        collect_git_changes(repo, "nonexistent-ref")
    assert err.value.code == "invalid_base"

    with pytest.raises(GitCollectionError) as dash_err:
        collect_git_changes(repo, "--all")
    assert dash_err.value.code == "invalid_base"


def test_m1_collects_untracked_unicode_spaces_deleted_staged_worktree_and_explicit_base(tmp_path: Path) -> None:
    repo = tmp_path / "中文 仓库"
    base_sha = _init_repo(repo, {"app/settings.py": "a = 1\n", "app/old.py": "old = 1\n"})

    # Committed change after base
    (repo / "app/settings.py").write_text("a = 2\n", encoding="utf-8")
    _git(repo, "add", "app/settings.py")
    _git(repo, "commit", "-qm", "second")

    # Stage a change, then overwrite worktree with different content
    (repo / "app/settings.py").write_bytes(b"a = 3\n")
    _git(repo, "add", "app/settings.py")
    (repo / "app/settings.py").write_bytes(b"a = 4\n")

    # Delete tracked file
    (repo / "app/old.py").unlink()

    # Add untracked Chinese/space file + non-python doc
    cn_path = repo / "app" / "中文 配置.py"
    cn_path.write_text("x = 1\n", encoding="utf-8")
    (repo / "notes.md").write_text("doc\n", encoding="utf-8")

    snapshot = collect_git_changes(repo, base_sha)

    assert snapshot.base_commit == base_sha
    assert [(e.path, e.change) for e in snapshot.entries] == [
        ("app/old.py", "deleted"),
        ("app/settings.py", "modified"),
        ("app/中文 配置.py", "added"),
        ("notes.md", "added"),
    ]
    settings_entry = next(e for e in snapshot.entries if e.path == "app/settings.py")
    assert settings_entry.base_oid is not None
    assert read_base_blob(snapshot.repo_root, settings_entry.base_oid) == b"a = 1\n"
    assert read_worktree_regular_file(snapshot.repo_root, "app/settings.py") == b"a = 4\n"


def test_m1_rename_is_split_into_deleted_and_added(tmp_path: Path) -> None:
    repo = tmp_path / "rename_repo"
    _init_repo(repo, {"app/before.py": "value = 1\n"})
    _git(repo, "mv", "app/before.py", "app/after.py")

    snapshot = collect_git_changes(repo, "HEAD")

    assert [(e.path, e.change) for e in snapshot.entries] == [
        ("app/after.py", "added"),
        ("app/before.py", "deleted"),
    ]


def test_m1_utf8_bom_and_invalid_encoding() -> None:
    assert decode_utf8_source(b"\xef\xbb\xbfx = 1\n") == "x = 1\n"
    with pytest.raises(FileEncodingError):
        decode_utf8_source(b"\xff\xfe\xff\n")


def test_m1_rejects_unsafe_relative_paths(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    with pytest.raises(UnsupportedFileError):
        read_worktree_regular_file(repo, "../outside.py")
    with pytest.raises(UnsupportedFileError):
        read_worktree_regular_file(repo, "/abs.py")
