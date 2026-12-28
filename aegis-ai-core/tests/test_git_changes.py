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


def test_m1_g3_rejects_ambiguous_short_ref_even_when_git_warnings_disabled(tmp_path: Path) -> None:
    repo = tmp_path / "ambig_repo"
    start_sha = _init_repo(repo, {"app/settings.py": "mode = 'clean'\n"})
    _git(repo, "branch", "qa-common-name")
    (repo / "app/settings.py").write_bytes(b'password = "demo-review-123456"\n')
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "second commit")
    tag_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "qa-common-name")

    # Explicit refs succeed.
    branch_snap = collect_git_changes(repo, "refs/heads/qa-common-name")
    assert branch_snap.base_commit == start_sha
    assert [(e.path, e.change) for e in branch_snap.entries] == [("app/settings.py", "modified")]

    tag_snap = collect_git_changes(repo, "refs/tags/qa-common-name")
    assert tag_snap.base_commit == tag_sha
    assert tag_snap.entries == ()

    # Ambiguous short name is rejected.
    with pytest.raises(GitCollectionError) as err:
        collect_git_changes(repo, "qa-common-name")
    assert err.value.code == "invalid_base"

    # Must still reject even when core.warnAmbiguousRefs=false suppresses Git's stderr warning.
    _git(repo, "config", "core.warnAmbiguousRefs", "false")
    with pytest.raises(GitCollectionError) as silent_err:
        collect_git_changes(repo, "qa-common-name")
    assert silent_err.value.code == "invalid_base"

    # Branch and tag pointing to the SAME commit are unambiguous and allowed.
    _git(repo, "branch", "same-commit-ref")
    _git(repo, "tag", "same-commit-ref")
    same_snap = collect_git_changes(repo, "same-commit-ref")
    assert same_snap.base_commit == tag_sha
    assert same_snap.entries == ()


def test_m1_g4_index_only_removal_with_identical_disk_file_is_no_changes(tmp_path: Path) -> None:
    repo = tmp_path / "rm_cached_repo"
    _init_repo(repo, {"app/settings.py": 'password = "demo-review-123456"\n'})
    _git(repo, "rm", "--cached", "-q", "app/settings.py")

    unchanged = collect_git_changes(repo, "HEAD")
    assert unchanged.entries == ()

    (repo / "app/settings.py").write_bytes(b"mode = 'clean'\n")
    changed = collect_git_changes(repo, "HEAD")
    assert [(e.path, e.change) for e in changed.entries] == [("app/settings.py", "modified")]


def test_m1_g7_preserves_trailing_space_in_rev_parse_toplevel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo_root"
    repo.mkdir()
    trailing_toplevel = f"{repo.resolve()} "

    def fake_run_git(_repo_path: Path, _args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(
            ["git"],
            0,
            stdout=f"true\n{trailing_toplevel}\n".encode(),
            stderr=b"",
        )

    observed_paths: list[str] = []

    def fake_samefile(first: os.PathLike[str] | str, second: os.PathLike[str] | str) -> bool:
        observed_paths.append(str(first))
        return True

    monkeypatch.setattr("src.scanner.git_changes._run_git", fake_run_git)
    monkeypatch.setattr("src.scanner.git_changes.os.path.samefile", fake_samefile)

    from src.scanner.git_changes import validate_repo_root

    assert validate_repo_root(repo) == repo.resolve()
    assert observed_paths == [str(Path(trailing_toplevel).resolve())]


def test_wp5a_clean_filter_is_never_executed_during_collection(tmp_path: Path) -> None:
    repo = tmp_path / "clean_filter_repo"
    _init_repo(
        repo,
        {
            ".gitattributes": "*.py filter=sideeffect\n",
            "app.py": "value = 1\n",
        },
    )
    marker = repo / "executed-by-scan"
    _git(repo, "config", "filter.sideeffect.clean", "touch executed-by-scan; cat")
    _git(repo, "config", "filter.sideeffect.required", "true")

    (repo / "app.py").write_bytes(b"value = 200000  # modified size to bypass stat cache\n")

    snapshot = collect_git_changes(repo, "HEAD")

    assert not marker.exists()
    assert [(e.path, e.change) for e in snapshot.entries] == [("app.py", "modified")]
    assert (
        read_worktree_regular_file(snapshot.repo_root, "app.py")
        == b"value = 200000  # modified size to bypass stat cache\n"
    )


def test_wp5a_all_git_invocations_disable_fsmonitor_and_optional_locks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "git_flags_repo"
    _init_repo(repo, {"app.py": "value = 1\n"})
    (repo / "app.py").write_bytes(b"value = 2\n")

    observed_cmds: list[list[str]] = []
    real_run = subprocess.run

    def spy_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        observed_cmds.append(list(cmd))
        return real_run(cmd, *args, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr("src.scanner.git_changes.subprocess.run", spy_run)

    snapshot = collect_git_changes(repo, "HEAD")
    assert [(e.path, e.change) for e in snapshot.entries] == [("app.py", "modified")]
    assert observed_cmds
    for cmd in observed_cmds:
        assert "--no-optional-locks" in cmd
        assert "core.fsmonitor=false" in cmd
        assert "diff" not in cmd
        assert "status" not in cmd


def test_wp5b_cached_removed_and_gitignored_file_unchanged_on_disk_is_not_deleted(tmp_path: Path) -> None:
    repo = tmp_path / "ignored_cached_rm_repo"
    _init_repo(repo, {"app.py": 'password = "demo-review-123456"\n'})

    _git(repo, "rm", "--cached", "-q", "app.py")
    (repo / ".gitignore").write_bytes(b"app.py\n")

    snapshot = collect_git_changes(repo, "HEAD")

    # Only .gitignore was added; app.py still exists on disk with identical bytes.
    assert [(e.path, e.change) for e in snapshot.entries] == [(".gitignore", "added")]

    # Modifying the ignored retained file must report it as modified, not deleted.
    (repo / "app.py").write_bytes(b"mode = 'clean'\n")
    modified_snapshot = collect_git_changes(repo, "HEAD")
    assert [(e.path, e.change) for e in modified_snapshot.entries] == [
        (".gitignore", "added"),
        ("app.py", "modified"),
    ]
