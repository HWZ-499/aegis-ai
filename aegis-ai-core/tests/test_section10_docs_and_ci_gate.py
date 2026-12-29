"""Section 10 regression gate: documentation hygiene, security policies, WP9 report, and default CI coverage."""

from __future__ import annotations

import re
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_LOCAL_PATH_PATTERNS = (
    re.compile(r"c:\\users\\ht341", re.IGNORECASE),
    re.compile(r"c:\\nodegoat", re.IGNORECASE),
    re.compile(r"c:\\path\\to\\project", re.IGNORECASE),
)


def test_section10_docs_have_no_local_machine_paths() -> None:
    checked_files = [
        _REPO_ROOT / "README.md",
        _REPO_ROOT / "docs" / "VERIFICATION_GUIDE.md",
        _REPO_ROOT / "docs" / "technical" / "DETECTION_QUALITY.md",
    ]
    offenders: list[str] = []
    for doc in checked_files:
        text = doc.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for pat in _LOCAL_PATH_PATTERNS:
                if pat.search(line):
                    offenders.append(f"{doc.relative_to(_REPO_ROOT)}:{line_no}: {line.strip()}")
    assert not offenders, "Found local machine paths in documentation:\n" + "\n".join(offenders)


def test_section10_docs_document_exit_codes_and_security_policies() -> None:
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    guide = (_REPO_ROOT / "docs" / "VERIFICATION_GUIDE.md").read_text(encoding="utf-8")

    # Root README summarizes exit code 2, AI destination/fallback guidance, and C/C++ disabled auto-apply.
    for marker in (
        "code 2",
        "fallback",
        "Automatic application of fixes is disabled",
    ):
        assert marker.lower() in readme.lower(), f"README.md missing required policy marker: {marker}"

    # Verification guide documents full exit codes (0/1/2), untrusted repo policy, AI egress policy,
    # C/C++ disabled auto-apply, and frozen fix_validator scope.
    for marker in (
        "AI_ALLOW_CLOUD_FALLBACK",
        "不可信仓库",
        "退出码",
        "C/C++",
        "范围冻结",
        "同一行有多个同类发现",
        "目标跨行",
    ):
        assert marker in guide, f"docs/VERIFICATION_GUIDE.md missing required policy marker: {marker}"


def test_section10_wp9_evaluation_report_is_documented() -> None:
    report = _REPO_ROOT / "docs" / "technical" / "WP9_TAINT_V2_EVALUATION.md"
    assert report.is_file(), "Missing docs/technical/WP9_TAINT_V2_EVALUATION.md"
    text = report.read_text(encoding="utf-8")
    for marker in (
        "fix/wp9-taint-engine-v2",
        "DVWA",
        "NodeGoat",
        "Django",
        "Flask",
        "889F9BFCE5B13831E76DB1808693036002570EA1749C39F72FE727682475A1DC",
        "55F27AEDB13CBC83B989266E9FC3C89DC1AC64F858AB2242EB40D8724B49B8A9",
        "001CF96D03B605F881DBA8E62EC527A62910DF19707F7FF9132E09DB5405DAB6",
        "C92D02C5DE9757C59D0EC707ACB41F182B0D4C0F8BABDE57A929E69861F6A5DA",
    ):
        assert marker in text, f"WP9 evaluation report missing required detail: {marker}"


def test_section10_ci_workflow_gates_all_wp_regression_tests() -> None:
    workflow = (_REPO_ROOT / ".github" / "workflows" / "security-scan.yml").read_text(encoding="utf-8")
    for required_ref in (
        "test_wp7_safe_fixes.py",
        "test_wp8_multibyte_incremental.py",
        "test_wp_r_rework.py",
        "test_wheel_dsl_rules.py",
        "test_git_changes.py",
        "test_incremental_scanner.py",
        "test_ai_provider.py",
        "test_llm_gateway.py",
        "test_lsp_server.py",
    ):
        assert required_ref in workflow, f"Default CI workflow missing explicit WP regression gate ref: {required_ref}"
