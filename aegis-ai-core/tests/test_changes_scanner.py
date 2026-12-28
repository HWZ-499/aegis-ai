"""Comprehensive M2/M3 tests for P1 scan_changes service and `aegis changes` CLI."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from src.analysis.analyzers.python_analyzer import PythonAnalyzer
from src.analysis.base import AnalysisContext, SecurityRule
from src.analysis.rule_engine import analyze_python, get_default_rules_for_language
from src.scanner.changes_cli import run_changes_command
from src.scanner.changes_scanner import exit_code_for_result, scan_changes
from src.scanner.cli import main as cli_main
from src.scanner.git_changes import FileReadError

EXPECTED_PYTHON_CORE_RULE_IDS = {
    "RCE_COMMAND_EXEC_PY_AST",
    "SQL_INJECTION_PY_AST",
    "XSS_RISK_PY_AST",
    "PATH_TRAVERSAL_PY_AST",
    "HARDCODED_CREDENTIALS_PY_AST",
    "DESERIALIZATION_PY_AST",
    "NOSQL_INJECTION_PY_AST",
    "OPEN_REDIRECT_PY_TAINT",
    "SSRF_PY_TAINT",
}

FIXTURE_CRED_A = 'password = "demo-review-123456"\n'
FIXTURE_CRED_B = 'password = "demo-review-654321"\n'
SAFE_PY = 'mode = "demo"\n'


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


def test_rule_set_consistency_uses_all_nine_builtin_python_rules_without_dsl(tmp_path: Path) -> None:
    rules = get_default_rules_for_language("python", include_dsl=False)
    rule_ids = {rule.rule_id for rule in rules}
    assert len(rules) == 9
    assert rule_ids == EXPECTED_PYTHON_CORE_RULE_IDS

    # Target repo custom DSL rules, .env, and baseline must be ignored by scan_changes.
    repo = tmp_path / "repo"
    _init_repo(repo, {"app/service.py": SAFE_PY})
    (repo / ".env").write_text("OPENAI_API_KEY=not-used\n", encoding="utf-8")
    (repo / ".aegis-baseline.json").write_text('{"version": 1, "findings": []}\n', encoding="utf-8")
    dsl_dir = repo / ".aegis" / "rules"
    dsl_dir.mkdir(parents=True)
    (dsl_dir / "custom.yaml").write_text(
        (
            "id: dsl.custom.local\n"
            "language: python\n"
            "severity: HIGH\n"
            'message: "custom"\n'
            "vuln_type: CUSTOM\n"
            "patterns:\n"
            "  - pattern: custom_sink($X)\n"
        ),
        encoding="utf-8",
    )
    (repo / "app/service.py").write_bytes(b"custom_sink(user_input)\n")

    result = scan_changes(repo, "HEAD")

    assert result["status"] == "complete"
    assert result["findings"] == []
    assert not (repo / ".aegis-cache").exists()


def test_non_credential_rules_rce_sqli_deserialization_and_taint_ssrf(tmp_path: Path) -> None:
    repo = tmp_path / "non_cred_repo"
    base_code = (
        "import pickle\n"
        "import requests\n"
        "from flask import request\n\n"
        "def handle(cursor):\n"
        "    user_id = request.args['id']\n"
        "    return user_id\n"
    )
    _init_repo(repo, {"app/views.py": base_code})

    updated_code = (
        "import pickle\n"
        "import requests\n"
        "from flask import request\n\n"
        "def handle(cursor):\n"
        "    user_id = request.args['id']\n"
        "    eval(user_id)\n"
        "    cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        "    pickle.loads(request.data)\n"
        "    url = request.args.get('url')\n"
        "    requests.get(url)\n"
        "    return user_id\n"
    )
    (repo / "app/views.py").write_bytes(updated_code.encode("utf-8"))

    first = scan_changes(repo, "HEAD")
    assert first["status"] == "complete"
    assert exit_code_for_result(first) == 0
    found_rules = {f["rule_id"] for f in first["findings"]}
    assert "RCE_COMMAND_EXEC_PY_AST" in found_rules
    assert "SQL_INJECTION_PY_AST" in found_rules
    assert "DESERIALIZATION_PY_AST" in found_rules
    assert "SSRF_PY_TAINT" in found_rules
    assert all(f["state"] == "new" for f in first["findings"])

    # Deterministic repeat scan yields identical business result.
    assert scan_changes(repo, "HEAD") == first

    # Commit vulnerable code, then insert blank lines above -> all findings stay existing.
    _git(repo, "add", "app/views.py")
    _git(repo, "commit", "-qm", "add non-cred vulns")
    (repo / "app/views.py").write_bytes(("\n\n" + updated_code).encode("utf-8"))
    moved = scan_changes(repo, "HEAD")
    assert moved["status"] == "complete"
    assert moved["summary"]["new"] == 0
    assert moved["summary"]["no_longer_detected"] == 0
    assert moved["summary"]["existing"] == len(first["findings"])
    for finding in moved["findings"]:
        assert finding["state"] == "existing"
        assert finding["after_line"] == finding["before_line"] + 2


def test_whitespace_and_comment_only_changes_keep_existing_findings(tmp_path: Path) -> None:
    repo = tmp_path / "ws_repo"
    _init_repo(repo, {"app/settings.py": FIXTURE_CRED_A})

    (repo / "app/settings.py").write_bytes(
        b'  # leading comment\npassword   =   "demo-review-123456"   # inline note\n'
    )

    result = scan_changes(repo, "HEAD")

    assert result["status"] == "complete"
    assert result["summary"]["new"] == 0
    assert result["summary"]["no_longer_detected"] == 0
    assert result["summary"]["existing"] == 1
    assert result["findings"] == [
        {
            "path": "app/settings.py",
            "rule_id": "HARDCODED_CREDENTIALS_PY_AST",
            "severity": "High",
            "state": "existing",
            "before_line": 1,
            "after_line": 2,
        }
    ]


def test_rename_reports_deleted_and_added_without_cross_path_pairing(tmp_path: Path) -> None:
    repo = tmp_path / "rename_repo"
    _init_repo(repo, {"app/old_settings.py": FIXTURE_CRED_A})
    _git(repo, "mv", "app/old_settings.py", "app/new_settings.py")

    result = scan_changes(repo, "HEAD")

    assert result["status"] == "complete"
    assert result["summary"]["changed_files"] == 2
    assert result["summary"]["compared_files"] == 2
    assert result["summary"]["new"] == 1
    assert result["summary"]["existing"] == 0
    assert result["summary"]["no_longer_detected"] == 1
    assert result["files"] == [
        {"path": "app/new_settings.py", "change": "added", "issue": None},
        {"path": "app/old_settings.py", "change": "deleted", "issue": None},
    ]
    assert result["findings"] == [
        {
            "path": "app/new_settings.py",
            "rule_id": "HARDCODED_CREDENTIALS_PY_AST",
            "severity": "High",
            "state": "new",
            "before_line": None,
            "after_line": 1,
        },
        {
            "path": "app/old_settings.py",
            "rule_id": "HARDCODED_CREDENTIALS_PY_AST",
            "severity": "High",
            "state": "no_longer_detected",
            "before_line": 1,
            "after_line": None,
        },
    ]


def test_utf8_bom_python_file_is_supported(tmp_path: Path) -> None:
    repo = tmp_path / "bom_repo"
    _init_repo(repo, {"app/settings.py": SAFE_PY})
    (repo / "app/settings.py").write_bytes(b"\xef\xbb\xbf" + FIXTURE_CRED_A.encode("utf-8"))

    result = scan_changes(repo, "HEAD")

    assert result["status"] == "complete"
    assert result["summary"]["new"] == 1
    assert result["findings"][0]["after_line"] == 1


def test_file_read_error_on_worktree_and_base_blob(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "read_err_repo"
    _init_repo(repo, {"app/settings.py": FIXTURE_CRED_A, "app/other.py": SAFE_PY})
    (repo / "app/settings.py").write_bytes(SAFE_PY.encode("utf-8"))
    (repo / "app/other.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))

    def fail_settings_read(repo_root: Path, rel_path: str) -> bytes:
        if rel_path == "app/settings.py":
            raise FileReadError("permission denied")
        return (repo_root / rel_path).read_bytes()

    monkeypatch.setattr("src.scanner.changes_scanner.read_worktree_regular_file", fail_settings_read)

    result = scan_changes(repo, "HEAD")

    assert result["status"] == "partial"
    assert exit_code_for_result(result) == 2
    assert result["summary"]["error_files"] == 1
    assert result["summary"]["compared_files"] == 1
    assert result["summary"]["no_longer_detected"] == 0
    assert result["files"] == [
        {"path": "app/other.py", "change": "modified", "issue": None},
        {"path": "app/settings.py", "change": "modified", "issue": "read_error"},
    ]
    assert [f["path"] for f in result["findings"]] == ["app/other.py"]

    # Base blob read failure also produces read_error and suppresses disappearance claims.
    monkeypatch.setattr(
        "src.scanner.changes_scanner.read_base_blob",
        lambda _root, _oid: (_ for _ in ()).throw(FileReadError("blob failed")),
    )
    base_err = scan_changes(repo, "HEAD")
    assert base_err["status"] == "partial"
    assert base_err["summary"]["error_files"] == 2
    assert base_err["findings"] == []


def test_git_process_failure_returns_failed_not_empty_no_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "git_fail_repo"
    _init_repo(repo, {"app/settings.py": SAFE_PY})

    def fail_subprocess(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError("git not found")

    monkeypatch.setattr("src.scanner.git_changes.subprocess.run", fail_subprocess)
    missing_git = scan_changes(repo, "HEAD")
    assert missing_git["status"] == "failed"
    assert missing_git["error"] == "git_error"
    assert missing_git["base_commit"] is None
    assert exit_code_for_result(missing_git) == 2

    # Non-zero exit from `git ls-tree` during collection must also fail explicitly rather than returning no_changes.
    real_run = subprocess.run

    def fail_on_ls_tree(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
        if "ls-tree" in cmd:
            return subprocess.CompletedProcess(cmd, 128, stdout=b"", stderr=b"fatal: simulated ls-tree failure")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr("src.scanner.git_changes.subprocess.run", fail_on_ls_tree)
    diff_fail = scan_changes(repo, "HEAD")
    assert diff_fail["status"] == "failed"
    assert diff_fail["error"] == "git_error"
    assert diff_fail["base_commit"] is None
    assert diff_fail["files"] == []
    assert diff_fail["findings"] == []


def test_symlink_escape_and_non_regular_python_paths_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside = tmp_path / "outside_secret.py"
    outside.write_bytes(FIXTURE_CRED_A.encode("utf-8"))

    repo = tmp_path / "symlink_repo"
    _init_repo(repo, {"app/ok.py": SAFE_PY})

    # 1. Base commit symlink mode (120000) works portably on all OSes without admin rights.
    blob_oid = _git(repo, "hash-object", "-w", "--stdin") if False else None
    proc = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"],
        cwd=repo,
        input=str(outside).encode("utf-8"),
        capture_output=True,
        check=True,
    )
    blob_oid = proc.stdout.decode("ascii").strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob_oid},app/link_in_base.py")
    _git(repo, "commit", "-qm", "commit symlink entry")

    # Replace committed symlink with regular file on disk -> left side is 120000 -> unsupported_file.
    (repo / "app/link_in_base.py").unlink(missing_ok=True)
    (repo / "app/link_in_base.py").write_bytes(SAFE_PY.encode("utf-8"))

    base_link_result = scan_changes(repo, "HEAD")
    assert base_link_result["status"] == "partial"
    assert base_link_result["files"] == [
        {"path": "app/link_in_base.py", "change": "modified", "issue": "unsupported_file"}
    ]
    assert base_link_result["findings"] == []

    # 2. Untracked worktree symlink escaping repo (simulated via os.lstat when OS restricts symlinks).
    (repo / "app/link_in_base.py").unlink()
    _git(repo, "checkout", "--", "app/link_in_base.py")
    fake_link = repo / "app/escape.py"
    fake_link.write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    real_lstat = os.lstat

    def mock_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(path, *args, **kwargs)
        if Path(path).name == "escape.py":
            return os.stat_result((stat.S_IFLNK | 0o777, *st[1:]))
        return st

    monkeypatch.setattr("src.scanner.git_changes.os.lstat", mock_lstat)
    escape_result = scan_changes(repo, "HEAD")
    assert escape_result["status"] == "partial"
    assert escape_result["files"] == [{"path": "app/escape.py", "change": "added", "issue": "unsupported_file"}]
    assert escape_result["findings"] == []


def test_rule_exception_and_taint_degradation_return_analysis_error_without_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "rule_err_repo"
    _init_repo(repo, {"app/settings.py": FIXTURE_CRED_A})
    (repo / "app/settings.py").write_bytes(FIXTURE_CRED_B.encode("utf-8"))

    class ExplodingRule(SecurityRule):
        def __init__(self) -> None:
            super().__init__(rule_id="EXPLODING_PY_RULE", severity="High", languages=["python"])

        def visit(self, node: Any, context: AnalysisContext) -> None:
            raise RuntimeError("INTERNAL_SECRET_DO_NOT_LEAK demo-review-654321")

    monkeypatch.setattr(
        "src.scanner.changes_scanner.get_default_rules_for_language",
        lambda *_args, **_kwargs: [ExplodingRule()],
    )

    rc = run_changes_command(["--repo", str(repo), "--base", "HEAD"])
    captured = capsys.readouterr()

    assert rc == 2
    assert "INTERNAL_SECRET_DO_NOT_LEAK" not in captured.out + captured.err
    assert "demo-review-654321" not in captured.out + captured.err
    assert str(repo) not in captured.out + captured.err
    payload = json.loads(captured.out)
    assert payload["status"] == "partial"
    assert payload["files"] == [{"path": "app/settings.py", "change": "modified", "issue": "analysis_error"}]
    assert payload["findings"] == []

    # Explicit taint degradation (missing tree-sitter parser) must not return silent empty findings.
    analyzer = PythonAnalyzer(get_default_rules_for_language("python", include_dsl=False))
    analyzer._ts_parser = None
    outcome = analyzer.analyze_detailed(SAFE_PY, Path("app/settings.py"))
    assert outcome.issue == "analysis_error"
    assert outcome.findings == []


def test_no_model_calls_offline_and_never_executes_target_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "offline_repo"
    marker = tmp_path / "should_never_exist.txt"
    _init_repo(repo, {"app/danger.py": SAFE_PY})
    # Top-level side-effecting Python code must NEVER be imported or executed.
    (repo / "app/danger.py").write_bytes(
        (f"open({str(marker)!r}, 'w').write('executed')\n" + FIXTURE_CRED_A).encode("utf-8")
    )

    def block_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("network access attempted during scan_changes")

    monkeypatch.setattr(socket, "socket", block_network)
    result = scan_changes(repo, "HEAD")

    assert result["status"] == "complete"
    assert result["summary"]["new"] == 1
    assert not marker.exists()


def test_legacy_cli_and_inline_suppression_remain_compatible(tmp_path: Path) -> None:
    # 1. Legacy analyze_python still honors inline `# aegis-ignore` suppression.
    suppressed_code = "# aegis-ignore\n" + FIXTURE_CRED_A
    assert analyze_python(suppressed_code, Path("app/settings.py"), include_dsl=False) == []

    # 2. Legacy path scan on a directory literally named `changes` works via `./changes`.
    changes_dir = tmp_path / "changes"
    changes_dir.mkdir()
    (changes_dir / "safe.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    output = tmp_path / "legacy.json"

    prev_cwd = Path.cwd()
    try:
        os.chdir(tmp_path)
        with pytest.raises(SystemExit) as exit_info:
            cli_main(
                [
                    "./changes",
                    "--format",
                    "json",
                    "--output",
                    str(output),
                    "--no-cache",
                    "--no-parallel",
                    "--no-fail-on-findings",
                ]
            )
    finally:
        os.chdir(prev_cwd)

    assert exit_info.value.code == 0
    legacy_report = json.loads(output.read_text(encoding="utf-8"))
    assert legacy_report["project_name"] == "changes"


def test_changes_cli_subprocess_avoids_ai_and_dotenv_imports(tmp_path: Path) -> None:
    repo = tmp_path / "clean_cli"
    _init_repo(repo, {"app/settings.py": SAFE_PY})
    core_root = Path(__file__).resolve().parents[1]

    probe = (
        "import json, sys\n"
        "from src.scanner.changes_cli import run_changes_command\n"
        "rc = run_changes_command(['--repo', sys.argv[1], '--base', 'HEAD'])\n"
        "forbidden = [m for m in ('dotenv', 'openai', 'chromadb', 'src.scanner.ai_analyzer', 'src.scanner.rag_enhancer') if m in sys.modules]\n"
        "sys.stderr.write(json.dumps({'rc': rc, 'forbidden': forbidden}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe, str(repo)],
        cwd=core_root,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    meta = json.loads(proc.stderr)
    assert meta["rc"] == 0
    assert meta["forbidden"] == []
    payload = json.loads(proc.stdout)
    assert payload["status"] == "no_changes"

    # Also verify CLI stderr is completely clean (no FutureWarning leaking site-packages host path)
    # when analyzing a modified Python file that triggers Tree-sitter initialization.
    (repo / "app/settings.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    cli_proc = subprocess.run(
        [sys.executable, "-m", "src.scanner.cli", "changes", "--repo", str(repo), "--base", "HEAD"],
        cwd=core_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert cli_proc.returncode == 0
    assert cli_proc.stderr == ""
    assert str(repo) not in cli_proc.stdout
    assert "demo-review-123456" not in cli_proc.stdout
    cli_payload = json.loads(cli_proc.stdout)
    assert cli_payload["status"] == "complete"
    assert cli_payload["summary"]["new"] == 1


def test_duplicate_finding_removal_and_move_preserve_order_and_multiplicity(tmp_path: Path) -> None:
    repo = tmp_path / "dup_repo"
    _init_repo(repo, {"app/settings.py": FIXTURE_CRED_A + FIXTURE_CRED_A})

    # Shift both down by 1 line -> both remain existing in ascending order (1->2, 2->3).
    (repo / "app/settings.py").write_bytes(("\n" + FIXTURE_CRED_A + FIXTURE_CRED_A).encode("utf-8"))
    moved = scan_changes(repo, "HEAD")
    assert moved["status"] == "complete"
    assert moved["summary"]["existing"] == 2
    assert moved["summary"]["new"] == 0
    assert moved["summary"]["no_longer_detected"] == 0
    assert [(f["before_line"], f["after_line"]) for f in moved["findings"]] == [(1, 2), (2, 3)]

    # Keep only one -> first pairs (1->1), second becomes no_longer_detected (2->None).
    (repo / "app/settings.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    reduced = scan_changes(repo, "HEAD")
    assert reduced["status"] == "complete"
    assert reduced["summary"]["existing"] == 1
    assert reduced["summary"]["no_longer_detected"] == 1
    assert [(f["state"], f["before_line"], f["after_line"]) for f in reduced["findings"]] == [
        ("existing", 1, 1),
        ("no_longer_detected", 2, None),
    ]


def test_submodule_and_directory_symlink_are_never_recursed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "submod_repo"
    base_sha = _init_repo(repo, {"app/ok.py": SAFE_PY})

    # Commit a gitlink (mode 160000) for a non-python submodule path and a .py path,
    # with actual directories and a nested Python file inside the submodule to prove non-recursion.
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{base_sha},vendor_sub")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{base_sha},weird_sub.py")
    _git(repo, "commit", "-qm", "add gitlinks")
    (repo / "vendor_sub").mkdir()
    (repo / "vendor_sub" / "nested_secret.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    (repo / "weird_sub.py").mkdir()

    # Compare base_sha -> worktree: vendor_sub is out_of_scope (not recursed), weird_sub.py is unsupported_file.
    result = scan_changes(repo, base_sha)
    assert result["status"] == "partial"
    assert result["files"] == [
        {"path": "vendor_sub", "change": "added", "issue": "out_of_scope"},
        {"path": "weird_sub.py", "change": "added", "issue": "unsupported_file"},
    ]
    assert result["findings"] == []

    # Directory symlink component along a Python path is also rejected without traversal.
    (repo / "linked_dir").mkdir()
    (repo / "linked_dir" / "inside.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    real_lstat = os.lstat

    def mock_dir_symlink(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(path, *args, **kwargs)
        if Path(path).name == "linked_dir":
            return os.stat_result((stat.S_IFLNK | 0o777, *st[1:]))
        return st

    monkeypatch.setattr("src.scanner.git_changes.os.lstat", mock_dir_symlink)
    dir_link_res = scan_changes(repo, "HEAD")
    assert dir_link_res["status"] == "partial"
    assert dir_link_res["files"] == [
        {"path": "linked_dir/inside.py", "change": "added", "issue": "unsupported_file"},
    ]
    assert dir_link_res["findings"] == []


def test_changes_cli_defaults_repo_and_base_when_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "defaults_repo"
    sha = _init_repo(repo, {"app/settings.py": SAFE_PY})
    (repo / "app/settings.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    monkeypatch.chdir(repo)

    rc = run_changes_command([])
    out = capsys.readouterr().out
    payload = json.loads(out)

    assert rc == 0
    assert payload["status"] == "complete"
    assert payload["base_commit"] == sha
    assert payload["summary"]["new"] == 1


def test_g3_ambiguous_short_ref_fails_with_invalid_base_and_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "g3_repo"
    start_sha = _init_repo(repo, {"app/settings.py": SAFE_PY})
    _git(repo, "branch", "qa-common-name")
    (repo / "app/settings.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "tag commit")
    tag_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "qa-common-name")
    _git(repo, "config", "core.warnAmbiguousRefs", "false")

    # Explicit branch and tag still work.
    assert scan_changes(repo, "refs/heads/qa-common-name")["base_commit"] == start_sha
    assert scan_changes(repo, "refs/tags/qa-common-name")["status"] == "no_changes"
    assert scan_changes(repo, tag_sha)["status"] == "no_changes"

    # Ambiguous short name returns failed + invalid_base + exit 2.
    rc = run_changes_command(["--repo", str(repo), "--base", "qa-common-name"])
    out = capsys.readouterr()
    payload = json.loads(out.out)
    assert rc == 2
    assert out.err == ""
    assert payload["status"] == "failed"
    assert payload["error"] == "invalid_base"
    assert payload["base_commit"] is None
    assert payload["files"] == []
    assert payload["findings"] == []


def test_t2_tree_sitter_error_tree_returns_partial_on_both_sides_and_preserves_valid_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    # 1. Controlled error-tree test on worktree side (mixed repo: one error-tree file + one valid file).
    repo = tmp_path / "t2_worktree_repo"
    _init_repo(repo, {"app/settings.py": FIXTURE_CRED_A, "app/other.py": SAFE_PY})
    (repo / "app/settings.py").write_bytes(b"def add():\n    return (1 +\n 2)\n")
    (repo / "app/other.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))

    # Run with real parser first: if tree-sitter flags has_error, verify real behavior.
    real_res = scan_changes(repo, "HEAD")
    real_parser = PythonAnalyzer(get_default_rules_for_language("python", include_dsl=False))._ts_parser
    assert real_parser is not None
    if real_parser.parse(b"def add():\n    return (1 +\n 2)\n").root_node.has_error:
        assert real_res["status"] == "partial"
        assert exit_code_for_result(real_res) == 2
        assert real_res["files"] == [
            {"path": "app/other.py", "change": "modified", "issue": None},
            {"path": "app/settings.py", "change": "modified", "issue": "analysis_error"},
        ]
        assert [f["path"] for f in real_res["findings"]] == ["app/other.py"]

    # 2. Controllable error-tree injection (future-proof even if tree-sitter grammar upgrades).
    class ErrorTreeParser:
        def __init__(self, inner: Any, error_marker: bytes) -> None:
            self._inner = inner
            self._error_marker = error_marker

        def parse(self, data: bytes) -> Any:
            if self._error_marker in data:
                return SimpleNamespace(root_node=SimpleNamespace(has_error=True, is_missing=False))
            return self._inner.parse(data)

    monkeypatch.setattr(
        "src.scanner.changes_scanner._create_python_core_analyzer",
        lambda: _analyzer_with_parser(ErrorTreeParser(real_parser, b"TRIGGER_ERROR_TREE")),
    )
    # Worktree side error tree
    (repo / "app/settings.py").write_bytes(b"x = 'TRIGGER_ERROR_TREE'\n")
    wt_err = scan_changes(repo, "HEAD")
    assert wt_err["status"] == "partial"
    assert exit_code_for_result(wt_err) == 2
    assert wt_err["files"] == [
        {"path": "app/other.py", "change": "modified", "issue": None},
        {"path": "app/settings.py", "change": "modified", "issue": "analysis_error"},
    ]
    assert [f["path"] for f in wt_err["findings"]] == ["app/other.py"]

    # Base side error tree
    base_repo = tmp_path / "t2_base_repo"
    _init_repo(base_repo, {"app/settings.py": "x = 'TRIGGER_ERROR_TREE'\n"})
    (base_repo / "app/settings.py").write_bytes(SAFE_PY.encode("utf-8"))
    base_err = scan_changes(base_repo, "HEAD")
    assert base_err["status"] == "partial"
    assert exit_code_for_result(base_err) == 2
    assert base_err["files"] == [{"path": "app/settings.py", "change": "modified", "issue": "analysis_error"}]
    assert base_err["findings"] == []


def _analyzer_with_parser(custom_parser: Any) -> PythonAnalyzer:
    analyzer = PythonAnalyzer(get_default_rules_for_language("python", include_dsl=False))
    analyzer._ts_parser = custom_parser
    return analyzer


def test_t3_internal_taint_and_graph_exceptions_propagate_without_leaking_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from src.analysis.taint import TaintAnalyzer
    from src.analysis.taint.taint_graph import TaintGraph

    repo = tmp_path / "t3_repo"
    _init_repo(repo, {"app/settings.py": SAFE_PY, "app/other.py": SAFE_PY})
    (repo / "app/settings.py").write_bytes(FIXTURE_CRED_A.encode("utf-8"))
    (repo / "app/other.py").write_bytes(FIXTURE_CRED_B.encode("utf-8"))

    # 1. Fault injected inside TaintAnalyzer._collect_assignments on one file only (mixed success + failure).
    real_collect = TaintAnalyzer._collect_assignments

    def fail_on_settings(self: Any, root_node: Any) -> None:
        if self._current_file.endswith("settings.py"):
            raise ValueError("P1_SIMULATED_INTERNAL_FAILURE")
        real_collect(self, root_node)

    monkeypatch.setattr(TaintAnalyzer, "_collect_assignments", fail_on_settings)
    rc = run_changes_command(["--repo", str(repo), "--base", "HEAD"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert rc == 2
    assert "P1_SIMULATED_INTERNAL_FAILURE" not in captured.out + captured.err
    assert captured.err == ""
    assert payload["status"] == "partial"
    assert payload["files"] == [
        {"path": "app/other.py", "change": "modified", "issue": None},
        {"path": "app/settings.py", "change": "modified", "issue": "analysis_error"},
    ]
    assert [f["path"] for f in payload["findings"]] == ["app/other.py"]

    # 2. Fault injected inside TaintGraph.find_paths_to_sinks (previously swallowed by safe_find_paths).
    monkeypatch.setattr(TaintAnalyzer, "_collect_assignments", real_collect)
    monkeypatch.setattr(
        TaintGraph,
        "find_paths_to_sinks",
        lambda _self: (_ for _ in ()).throw(RuntimeError("P1_GRAPH_INTERNAL_LEAK")),
    )
    rc2 = run_changes_command(["--repo", str(repo), "--base", "HEAD"])
    captured2 = capsys.readouterr()
    payload2 = json.loads(captured2.out)
    assert rc2 == 2
    assert "P1_GRAPH_INTERNAL_LEAK" not in captured2.out + captured2.err
    assert captured2.err == ""
    assert payload2["status"] == "partial"
    assert payload2["findings"] == []
    assert all(f["issue"] == "analysis_error" for f in payload2["files"])


def test_l2_deleted_python_file_under_symlinked_ancestor_is_unsupported_not_disappeared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "l2_repo"
    _init_repo(repo, {"app/settings.py": FIXTURE_CRED_A})

    # Delete tracked file so Git reports `D app/settings.py`, while simulating `app` replaced by a dir symlink.
    (repo / "app/settings.py").unlink()
    real_lstat = os.lstat

    def mock_dir_symlink(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> os.stat_result:
        st = real_lstat(path, *args, **kwargs)
        if Path(path).name == "app":
            return os.stat_result((stat.S_IFLNK | 0o777, *st[1:]))
        return st

    monkeypatch.setattr("src.scanner.git_changes.os.lstat", mock_dir_symlink)
    result = scan_changes(repo, "HEAD")

    assert result["status"] == "partial"
    assert exit_code_for_result(result) == 2
    assert result["files"] == [{"path": "app/settings.py", "change": "deleted", "issue": "unsupported_file"}]
    assert result["findings"] == []


def test_m3_single_line_multiple_statements_preserves_existing_finding(tmp_path: Path) -> None:
    repo = tmp_path / "m3_repo"
    _init_repo(repo, {"app/settings.py": "label = 1; " + FIXTURE_CRED_A})

    # Changing only the adjacent unrelated statement keeps the finding as existing (1 -> 1).
    (repo / "app/settings.py").write_bytes(("中文名称 = 2; " + FIXTURE_CRED_A).encode("utf-8"))
    unchanged_hit = scan_changes(repo, "HEAD")
    assert unchanged_hit["status"] == "complete"
    assert unchanged_hit["findings"] == [
        {
            "path": "app/settings.py",
            "rule_id": "HARDCODED_CREDENTIALS_PY_AST",
            "severity": "High",
            "state": "existing",
            "before_line": 1,
            "after_line": 1,
        }
    ]

    # Changing the hit statement itself splits into new + no_longer_detected.
    (repo / "app/settings.py").write_bytes(("label = 1; " + FIXTURE_CRED_B).encode("utf-8"))
    replaced_hit = scan_changes(repo, "HEAD")
    assert replaced_hit["status"] == "complete"
    assert [(f["state"], f["before_line"], f["after_line"]) for f in replaced_hit["findings"]] == [
        ("new", None, 1),
        ("no_longer_detected", 1, None),
    ]


def test_w1_invalid_escape_syntax_warning_does_not_pollute_cli_stderr(tmp_path: Path) -> None:
    repo = tmp_path / "w1_repo"
    _init_repo(repo, {"app/settings.py": SAFE_PY})
    (repo / "app/settings.py").write_bytes(b"path = 'demo\\path'\n")
    core_root = Path(__file__).resolve().parents[1]

    proc = subprocess.run(
        [sys.executable, "-m", "src.scanner.cli", "changes", "--repo", str(repo), "--base", "HEAD"],
        cwd=core_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0
    assert proc.stderr == ""
    payload = json.loads(proc.stdout)
    assert payload["status"] == "complete"
    assert payload["findings"] == []


def test_m4_same_line_independent_hits_and_line_join_split_preserve_multiplicity(tmp_path: Path) -> None:
    stmt_a = FIXTURE_CRED_A.rstrip()
    stmt_b = 'api_key = "demo-review-202938"'
    stmt_c = 'api_key = "demo-review-302938"'

    def run_case(name: str, before: str, after: str) -> dict[str, Any]:
        repo = tmp_path / name
        _init_repo(repo, {"app/settings.py": before + "\n"})
        (repo / "app/settings.py").write_bytes((after + "\n").encode("utf-8"))
        return scan_changes(repo, "HEAD")

    def states(res: dict[str, Any]) -> list[tuple[str, int | None, int | None]]:
        return sorted(
            [(f["state"], f["before_line"], f["after_line"]) for f in res["findings"]],
            key=lambda row: (row[0], row[1] or 0, row[2] or 0),
        )

    # M4a: add two independent hits on the same line -> 2 new
    r_a = run_case("m4a", SAFE_PY.rstrip(), f"{stmt_a}; {stmt_b}")
    assert states(r_a) == [("new", None, 1), ("new", None, 1)]
    assert r_a["summary"]["new"] == 2

    # M4b: append second hit to existing line -> 1 existing + 1 new
    r_b = run_case("m4b", stmt_a, f"{stmt_a}; {stmt_b}")
    assert states(r_b) == [("existing", 1, 1), ("new", None, 1)]

    # M4c: replace second hit's literal on same line -> 1 existing + 1 new + 1 no_longer_detected
    r_c = run_case("m4c", f"{stmt_a}; {stmt_b}", f"{stmt_a}; {stmt_c}")
    assert states(r_c) == [("existing", 1, 1), ("new", None, 1), ("no_longer_detected", 1, None)]

    # M4d: join two separate lines onto one line -> 2 existing (1->1, 2->1)
    r_d = run_case("m4d", f"{stmt_a}\n{stmt_b}", f"{stmt_a}; {stmt_b}")
    assert states(r_d) == [("existing", 1, 1), ("existing", 2, 1)]

    # M4e: split one line into two lines -> 2 existing (1->1, 1->2)
    r_e = run_case("m4e", f"{stmt_a}; {stmt_b}", f"{stmt_a}\n{stmt_b}")
    assert states(r_e) == [("existing", 1, 1), ("existing", 1, 2)]

    # M4f: identical statements joined onto one line -> 2 existing (1->1, 2->1), and removing one -> 1 existing + 1 lost
    r_f = run_case("m4f", f"{stmt_a}\n{stmt_a}", f"{stmt_a}; {stmt_a}")
    assert states(r_f) == [("existing", 1, 1), ("existing", 2, 1)]
    r_f2 = run_case("m4f_reduce", f"{stmt_a}; {stmt_a}", stmt_a)
    assert states(r_f2) == [("existing", 1, 1), ("no_longer_detected", 1, None)]


def test_m4_same_position_duplicate_emit_still_suppressed_and_legacy_dedup_preserved(
    tmp_path: Path,
) -> None:
    # 1. Single multi-target Assign emits twice at the EXACT same AST node span -> must still dedup to 1.
    repo = tmp_path / "same_pos_repo"
    _init_repo(repo, {"app/settings.py": SAFE_PY})
    (repo / "app/settings.py").write_bytes(b'password = secret = "demo-review-123456"\n')
    multi_target = scan_changes(repo, "HEAD")
    assert multi_target["status"] == "complete"
    assert multi_target["summary"]["new"] == 1
    assert len(multi_target["findings"]) == 1

    # 2. Custom rule emitting twice for the exact same AST node in one visit -> deduplicated to 1.
    class DoubleEmitRule(SecurityRule):
        def __init__(self) -> None:
            super().__init__(rule_id="DOUBLE_EMIT_TEST", severity="High", languages=["python"])

        def visit(self, node: Any, context: AnalysisContext) -> None:
            if isinstance(node, __import__("ast").Assign):
                context.add_finding({"type": "TEST", "rule_id": self.rule_id, "severity": "High", "line": node.lineno})
                context.add_finding({"type": "TEST", "rule_id": self.rule_id, "severity": "High", "line": node.lineno})

    analyzer = PythonAnalyzer([DoubleEmitRule()])
    # One statement emitting twice -> suppressed to 1.
    single = analyzer.analyze_detailed("x = 1\n", Path("app/settings.py"))
    assert single.issue is None
    assert len(single.findings) == 1
    # Two separate statements on the same line, each emitting twice -> 2 independent hits preserved.
    two_stmts = analyzer.analyze_detailed("x = 1; y = 2\n", Path("app/settings.py"))
    assert two_stmts.issue is None
    assert len(two_stmts.findings) == 2

    # 3. Nested sub-expressions inside ONE statement (e.g. open(os.path.join(...))) still deduplicate to 1.
    nested_code = (
        "import os\n"
        "from flask import request\n\n"
        "def load():\n"
        "    file_path = request.args['p']\n"
        '    return open(os.path.join("/var/www", file_path), "rb").read()\n'
    )
    nested_res = PythonAnalyzer(get_default_rules_for_language("python", include_dsl=False)).analyze_detailed(
        nested_code, Path("app/views.py")
    )
    assert nested_res.issue is None
    assert [(f["rule_id"], f["line"]) for f in nested_res.findings] == [("PATH_TRAVERSAL_PY_AST", 6)]

    # 4. Legacy PythonAnalyzer.analyze() and analyze_python() keep original (rule_id, line, type) dedup.
    joined = FIXTURE_CRED_A.rstrip() + '; api_key = "demo-review-202938"\n'
    legacy_findings = analyze_python(joined, Path("app/settings.py"), include_dsl=False)
    assert len(legacy_findings) == 1


def test_wp5b_git_rm_cached_and_gitignored_has_no_false_disappeared_findings(tmp_path: Path) -> None:
    repo = tmp_path / "wp5b_scan_repo"
    _init_repo(repo, {"app.py": FIXTURE_CRED_A})

    _git(repo, "rm", "--cached", "-q", "app.py")
    (repo / ".gitignore").write_bytes(b"app.py\n")

    result = scan_changes(repo, "HEAD")

    assert result["summary"]["no_longer_detected"] == 0
    assert [f for f in result["findings"] if f["state"] == "no_longer_detected"] == []
    assert result["files"] == [{"path": ".gitignore", "change": "added", "issue": "out_of_scope"}]
