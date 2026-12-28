"""WP6 regression tests: built wheel must bundle and load all built-in DSL rules via importlib.resources."""

from __future__ import annotations

import importlib.util
import inspect
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

from src.analysis.dsl import dsl_adapter


def _core_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _source_dsl_rule_names() -> set[str]:
    dsl_dir = _core_root() / "src" / "analysis" / "rules" / "dsl"
    return {p.name for p in dsl_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}}


def _build_wheel(wheel_dir: Path) -> Path:
    wheel_dir.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "pip", "wheel", "--no-deps"]
    if importlib.util.find_spec("setuptools") is not None and importlib.util.find_spec("wheel") is not None:
        cmd.append("--no-build-isolation")
    cmd.extend([str(_core_root()), "-w", str(wheel_dir)])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert proc.returncode == 0, f"pip wheel failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    wheels = list(wheel_dir.glob("aegis_ai_core-*.whl"))
    assert len(wheels) == 1, f"Expected 1 wheel, found: {wheels}"
    return wheels[0]


def test_wp6_wheel_bundles_all_builtin_dsl_rules(tmp_path: Path) -> None:
    expected_names = _source_dsl_rule_names()
    assert expected_names, "Source repo must contain built-in DSL rule files"

    wheel_path = _build_wheel(tmp_path / "dist")
    with zipfile.ZipFile(wheel_path) as archive:
        packaged_names = {
            Path(name).name
            for name in archive.namelist()
            if name.startswith("src/analysis/rules/dsl/") and Path(name).suffix.lower() in {".yaml", ".yml"}
        }

    assert packaged_names == expected_names


def test_wp6_installed_wheel_loads_builtin_dsl_rules_and_matches_dsl_only_sample(tmp_path: Path) -> None:
    expected_names = _source_dsl_rule_names()
    wheel_path = _build_wheel(tmp_path / "dist")

    # Unpack wheel into an isolated site directory outside the repo checkout.
    wheel_site = tmp_path / "wheel_site"
    wheel_site.mkdir()
    with zipfile.ZipFile(wheel_path) as archive:
        archive.extractall(wheel_site)

    work_dir = tmp_path / "isolated_run"
    work_dir.mkdir()
    sample_file = work_dir / "routes.js"
    sample_file.write_text("res.send(req.query.name);\n", encoding="utf-8")

    probe = (
        "import json, pathlib, sys\n"
        "wheel_site = str(pathlib.Path(sys.argv[1]).resolve())\n"
        "repo_core = str(pathlib.Path(sys.argv[2]).resolve())\n"
        "sample = pathlib.Path(sys.argv[3])\n"
        "sys.path[:] = [wheel_site] + [p for p in sys.path if p and pathlib.Path(p).resolve() != pathlib.Path(repo_core)]\n"
        "import src\n"
        "from src.analysis.dsl.dsl_adapter import load_dsl_rule_definitions\n"
        "from src.analysis.rule_engine import analyze_source\n"
        "defs = load_dsl_rule_definitions()\n"
        "rule_ids = sorted(rule.id for rules in defs.values() for rule in rules)\n"
        "source = sample.read_text(encoding='utf-8')\n"
        "ast_only = analyze_source(source, sample, language='javascript', include_dsl=False)\n"
        "with_dsl = analyze_source(source, sample, language='javascript', include_dsl=True)\n"
        "print(json.dumps({\n"
        "    'src_file': str(pathlib.Path(src.__file__).resolve()),\n"
        "    'rule_count': len(rule_ids),\n"
        "    'rule_ids': rule_ids,\n"
        "    'ast_only_count': len(ast_only),\n"
        "    'dsl_hits': [f.get('rule_id') for f in with_dsl],\n"
        "}))\n"
    )
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    proc = subprocess.run(
        [sys.executable, "-c", probe, str(wheel_site), str(_core_root()), str(sample_file)],
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert proc.returncode == 0, f"Isolated wheel probe failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    payload = json.loads(proc.stdout)

    assert Path(payload["src_file"]).is_relative_to(wheel_site.resolve())
    assert payload["rule_count"] == len(expected_names)
    assert payload["ast_only_count"] == 0
    assert "dsl.javascript.xss-response-send" in payload["dsl_hits"]


def test_wp6_builtin_dsl_loader_uses_importlib_resources() -> None:
    source = inspect.getsource(dsl_adapter.load_dsl_rule_definitions)
    assert "__file__" not in source
