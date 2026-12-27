"""Offline paired review pilot. Run from the coordinator's environment, never a participant session."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import statistics
import subprocess
import tempfile
import time

BASE = "b541a26170f027b6651fa7725eaa015004eba542"
MAIN = "app/mail.py"
AUX = "app/jobs.py"
OFF = "app/preview.py"
KEY = 'api_key = "sample-not-a-real-key-012357"'
PW = 'password = "mock-only-config-987654"'
PLAIN = 'mode = "local"'
TASK = """审阅一份 Python 配置变更。先读 diff.patch，按需查看 repo/ 下的文件。
若提供 aegis.json，可参考其中的扫描结果。仅使用本卡内容，只读，不运行项目或其他扫描器。

只检查部署清单 deployment.json 中启用的 Python 模块。报告本次新引入的两类配置：
1. password 或 api_key 被直接赋值为非空字符串常量。
2. DEBUG 被直接赋值为 True。
每个命中以工作区的 文件:行号 记录。同一行有两个独立命中就写两次。
相同赋值只移动行号、空白调整、旧项移除均不算新增。替换常量算新增。
未启用模块不报。变更后无法解析的启用模块只列入 incomplete，继续检查其他文件。
路径均相对 repo/，行号从 1 开始。不要输出源码、配置值或其他说明。
只返回 JSON，结构为 {"new": ["相对路径:行号"], "incomplete": ["相对路径"]}，无项时用空数组。
"""


def scenarios():
    # Fixed policy labels. The scanner is never the source of truth.
    return [
        ("append", {MAIN: PW}, {MAIN: PW + "; " + KEY}, [MAIN + ":1"], []),
        ("preview", {}, {OFF: PW}, [], []),
        ("move", {AUX: KEY}, {AUX: "# 迁移配置\n\n" + KEY}, [], []),
        ("toggle", {MAIN: "DEBUG = False"}, {MAIN: "DEBUG = True"}, [MAIN + ":1"], []),
        ("replace", {AUX: PW}, {AUX: PW.replace("987654", "123459")}, [AUX + ":1"], []),
        ("mixed", {MAIN: PW}, {MAIN: "mode = (", AUX: KEY}, [AUX + ":1"], [MAIN]),
        ("remove", {MAIN: KEY}, {MAIN: PLAIN, OFF: KEY}, [], []),
        ("two", {}, {MAIN: KEY + "; " + KEY, OFF: PW}, [MAIN + ":1", MAIN + ":1"], []),
    ]


def dump(path, obj):
    path.write_text(
        json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(folder):
    entries = {
        p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in folder.rglob("*")
        if p.is_file() and ".git" not in p.relative_to(folder).parts
    }
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def write_files(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes((text + "\n").encode("utf-8"))


def snapshot(before, after, cli, work):
    # No arbitrary input repositories, inherited Git configuration or project code.
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("GIT_", "AEGIS_"))
    }
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_TERMINAL_PROMPT="0",
        GIT_AUTHOR_DATE="2026-12-25T00:00:00Z",
        GIT_COMMITTER_DATE="2026-12-25T00:00:00Z",
    )
    root = work / "repo"
    root.mkdir()

    def git(*args):
        return subprocess.run(
            [
                "git",
                "-c",
                "user.name=P2",
                "-c",
                "user.email=pilot@example.invalid",
                "-c",
                "core.autocrlf=false",
                *args,
            ],
            env=env,
            cwd=root,
            timeout=30,
            check=True,
            capture_output=True,
        ).stdout

    git("init", "-q", "--template=")
    files = {
        MAIN: PLAIN,
        AUX: PLAIN,
        OFF: PLAIN,
        "app/theme.py": 'theme = "light"',
        "app/metrics.py": "interval = 15",
        "docs/notes.md": "Weekly build",
        "deployment.json": json.dumps({"enabled": [MAIN, AUX]}),
        **before,
    }
    write_files(root, files)
    git("add", "-A")
    git("commit", "-qm", "pilot base")
    write_files(
        root,
        {"app/theme.py": 'theme = "dark"', "docs/notes.md": "Nightly build", **after},
    )
    patch = git("diff", "--no-ext-diff", "--no-textconv", "HEAD", "--")
    head = git("rev-parse", "HEAD").decode().strip()
    signature = digest(root)
    start = time.perf_counter()
    proc = subprocess.run(
        [cli, "changes", "--repo", str(root), "--base", "HEAD"],
        cwd=work,
        env=env,
        timeout=45,
        capture_output=True,
    )
    overhead = round((time.perf_counter() - start) * 1000)
    data = json.loads(proc.stdout)
    wanted = "partial" if "mode = (" in after.values() else "complete"
    if (
        proc.returncode != (2 if wanted == "partial" else 0)
        or proc.stderr
        or data.get("status") != wanted
        or data.get("base_commit") != head
        or data.get("profile") != "python-core-v1"
        or data.get("schema_version") != "1.0"
        or digest(root) != signature
        or git("diff", "--no-ext-diff", "--no-textconv", "HEAD", "--") != patch
    ):
        raise ValueError("Unexpected CLI, comparison or worktree mutation")
    if any(
        marker in json.dumps(data, ensure_ascii=False)
        for marker in [str(root), "mock-only-config-", "sample-not-a-real-key-"]
    ):
        raise ValueError("Unexpected source marker or absolute path in tool output")
    return root, patch, data, overhead


def prepare(out, cli, seed):
    executable = shutil.which(cli)
    if not executable:
        raise ValueError("Use --cli with the trusted installed P1 executable")
    executable = str(Path(executable).resolve())
    out.mkdir(parents=True, exist_ok=False)
    cards = out / "cards"
    cards.mkdir()
    rng = random.Random(seed)
    cases = scenarios()
    rng.shuffle(cases)
    order = ["AB", "BA"] * (len(cases) // 2)
    rng.shuffle(order)
    plan, form, audit = [], [], []
    for (name, before, after, hits, incomplete), arms in zip(cases, order, strict=True):
        with tempfile.TemporaryDirectory() as td:
            root, patch, data, elapsed = snapshot(before, after, executable, Path(td))
            audit.append(
                {
                    "case": name,
                    "status": data["status"],
                    "summary": data["summary"],
                    "scan_ms": elapsed,
                    "changed_files": len(data["files"]),
                }
            )
            for arm in arms:
                uid = f"{rng.getrandbits(64):016x}"
                card = cards / uid
                card.mkdir()
                shutil.copytree(
                    root, card / "repo", ignore=shutil.ignore_patterns(".git")
                )
                (card / "diff.patch").write_bytes(patch)
                (card / "TASK.md").write_text(TASK, encoding="utf-8")
                if arm == "B":
                    dump(card / "aegis.json", data)
                plan.append(
                    {
                        "id": uid,
                        "case": name,
                        "arm": arm,
                        "hash": digest(card),
                        "scan_ms": elapsed if arm == "B" else 0,
                        "new": hits,
                        "incomplete": incomplete,
                        "relevant": ["deployment.json", *after],
                    }
                )
                form.append(
                    dict(
                        id=uid,
                        session=None,
                        settings=None,
                        elapsed_ms=None,
                        tokens=None,
                        outcome=None,
                        read_aegis=None,
                        files_read=None,
                        new=None,
                        incomplete=None,
                    )
                )
    dump(out / "plan.json", {"base": BASE, "seed": seed, "trials": plan})
    dump(out / "responses.template.json", form)
    dump(out / "preflight.json", audit)
    print(
        f"{len(cases)} pairs prepared, {len(plan)} cards. No Agent results collected."
    )


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(plan, rows):
    trials = plan["trials"]
    require(plan["base"] == BASE and len(trials) == 2 * len(scenarios()), "Wrong pilot")
    require(
        isinstance(rows, list) and len(rows) == len(trials), "Missing or extra runs"
    )
    unique = set()
    settings = set()
    expected = {(case[0], arm) for case in scenarios() for arm in "AB"}
    require({(t["case"], t["arm"]) for t in trials} == expected, "Missing pair")
    require(len({t["id"] for t in trials}) == len(trials), "Duplicate trial")
    labels = {
        name: (hits, incomplete, ["deployment.json", *after])
        for name, _, after, hits, incomplete in scenarios()
    }
    for trial, row in zip(trials, rows, strict=True):
        require(
            (trial["new"], trial["incomplete"], trial["relevant"])
            == labels[trial["case"]],
            "Labels differ from the frozen pilot",
        )
        uid = trial["id"]
        require(
            isinstance(uid, str)
            and len(uid) == 16
            and all(c in "0123456789abcdef" for c in uid),
            "Unexpected trial ID",
        )
        require(
            row["outcome"] in ("answered", "invalid", "timeout"), "Missing run outcome"
        )
        require(
            type(row["read_aegis"]) is bool
            and (trial["arm"] == "B" or not row["read_aegis"]),
            "Missing or contaminated tool exposure",
        )
        require(row["id"] == trial["id"], "Use the original order and trial IDs")
        for key in ("session", "settings"):
            require(
                isinstance(row[key], str) and row[key].strip(),
                "Missing session or model configuration",
            )
        require(row["session"] not in unique, "A session cannot be reused")
        unique.add(row["session"])
        settings.add(row["settings"])
        for key in ("new", "incomplete", "files_read"):
            require(
                isinstance(row[key], list)
                and all(isinstance(s, str) and s.strip() for s in row[key]),
                f"Invalid {key}",
            )
        require(
            type(row["elapsed_ms"]) is int and row["elapsed_ms"] > 0,
            "Missing wall time",
        )
        require(
            row["tokens"] is None or type(row["tokens"]) is int and row["tokens"] > 0,
            "Invalid token count",
        )
    require(len(settings) == 1, "Model configuration changed")


def score(folder, rows):
    plan = load(folder / "plan.json")
    validate(plan, rows)
    pairs = {}
    for t, row in zip(plan["trials"], rows, strict=True):
        card = folder / "cards" / t["id"]
        require(card.is_dir() and digest(card) == t["hash"], "Card changed")
        allowed = {
            p.relative_to(card / "repo").as_posix()
            for p in (card / "repo").rglob("*")
            if p.is_file()
        }
        opened = set(row["files_read"])
        require(opened <= allowed, "Unexpected source path")
        answered = row["outcome"] == "answered"
        hits_ok = answered and sorted(row["new"]) == sorted(t["new"])
        issues_ok = answered and sorted(row["incomplete"]) == sorted(t["incomplete"])
        pairs.setdefault(t["case"], {})[t["arm"]] = dict(
            correct=hits_ok and issues_ok,
            outcome=row["outcome"],
            read_aegis=row["read_aegis"],
            new_correct=hits_ok,
            incomplete_correct=issues_ok,
            unrelated=len(opened - set(t["relevant"])),
            opened=len(opened),
            total_ms=row["elapsed_ms"] + t["scan_ms"],
            tokens=row["tokens"],
        )
    result = {"pairs": len(pairs), "wins_B": 0, "losses_B": 0}
    result["B_read_aegis"] = sum(p["B"]["read_aegis"] for p in pairs.values())
    for arm in "AB":
        result["correct_" + arm] = sum(p[arm]["correct"] for p in pairs.values())
    for pair in pairs.values():
        a, b = pair["A"]["correct"], pair["B"]["correct"]
        result["wins_B"] += int(b and not a)
        result["losses_B"] += int(a and not b)
    for metric in ("opened", "unrelated", "total_ms", "tokens"):
        diffs = [
            p["B"][metric] - p["A"][metric]
            for p in pairs.values()
            if p["B"][metric] is not None and p["A"][metric] is not None
        ]
        result[metric] = {
            "valid_pairs": len(diffs),
            "median_B_minus_A": statistics.median(diffs) if diffs else None,
        }
    return {"summary": result, "by_case": pairs}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    prep = sub.add_parser("prepare")
    prep.add_argument("out", type=Path)
    prep.add_argument("--cli", required=True)
    prep.add_argument("--seed", type=int, default=secrets.randbits(32))
    report = sub.add_parser("score")
    report.add_argument("out", type=Path)
    report.add_argument("responses", type=Path)
    args = parser.parse_args()
    if args.cmd == "prepare":
        prepare(args.out, args.cli, args.seed)
    else:
        print(json.dumps(score(args.out, load(args.responses)), indent=2))


if __name__ == "__main__":
    main()
