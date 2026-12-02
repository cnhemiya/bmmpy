#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LICENSE  MulanPSL2

@brief bmmpy 规范库自检工具：死链、悬空编号、基线数字漂移三类文档失效的检查。

为什么存在
----------
规范库由 AI 维护，而 AI 在本项目里真实犯过这三类错：

1. **编号漂移**：三个 agent 各自用 `PF-xx`／`PH-xx`／`F-02-NEW-x`，台账统一成
   `NEWP-xx` 后，测试文件里的引用就成了查不到的死引用。
2. **数字滞后**：文档手写的 `1078`／`1256`、用例分项 `40`／`66`、覆盖率 `96%`
   多次落后于实测，分项相加与合计对不上（1269 != 1270）。
3. **死链**：`SPEC.md` 拆分后，指向 `BEHAVIOR.md` 的链接全部失效。

用法
----
    python3 scripts/spec_guard.py            # 快检：死链 + 悬空编号 + 数字一致性
    python3 scripts/spec_guard.py --full     # 附带重跑 pytest / coverage 取实测值

退出码：0 表示全部通过；1 表示发现问题（可直接当门禁挂在提交前）。
"""

import argparse
import glob
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 参与检查的 markdown 文档
DOC_GLOBS = ["SPEC.md", "AGENTS.md", "docs/spec/*.md"]

# 受管理的编号前缀 → 该前缀的「定义」应出现在哪个文件（None 表示不限制）
PREFIXES = ("C", "AC", "KL", "OPEN", "NEWP", "TBD")

# 历史审查编号：只允许出现在测试文件/commit message 里，文档中不校验其定义
LEGACY_NOTE = "（历史编号 F/S/H/P/R-xx 不校验）"

# 数字对账时忽略的行：包含这些片段的行不做总数校验
IGNORE_NUMBER_HINTS = ("689", "分模块", "→")


def collect_docs():
    """返回 {相对路径: 文本} 。"""
    docs = {}
    for pattern in DOC_GLOBS:
        for path in sorted(glob.glob(os.path.join(ROOT, pattern))):
            rel = os.path.relpath(path, ROOT)
            with open(path, encoding="utf-8") as fh:
                docs[rel] = fh.read()
    return docs


def check_dead_links(docs):
    """检查 markdown 相对链接的目标是否存在。"""
    problems = []
    pat = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    for rel, text in docs.items():
        base = os.path.dirname(os.path.join(ROOT, rel))
        for lineno, line in enumerate(text.splitlines(), 1):
            for target in pat.findall(line):
                if target.startswith(("http://", "https://", "#", "mailto:")):
                    continue
                clean = target.split("#")[0].strip()
                if not clean or clean.startswith("`"):
                    continue
                resolved = os.path.normpath(os.path.join(base, clean))
                if not os.path.exists(resolved):
                    problems.append("%s:%d → %s" % (rel, lineno, target))
    return problems


def find_definitions(docs):
    """识别编号「定义」。

    判据：**表格首列**或**标题**里的编号才算定义。正文中间列出现 `见 AC-03` 属于
    引用而非定义——按"首列"判定可同时避免漏判 `| OPEN-02 | …` 这种无反引号无加粗
    的格式，也不会把引用误当定义。
    """
    defined = set()
    id_re = re.compile(r"^(?:%s)-\d+$" % "|".join(PREFIXES))
    head_re = re.compile(r"^#{2,4}\s+((?:%s)-\d+)\b" % "|".join(PREFIXES))
    for rel, text in docs.items():
        for line in text.splitlines():
            s = line.strip()
            m = head_re.match(s)
            if m:
                defined.add(m.group(1))
                continue
            if s.startswith("|"):
                first = s.strip("|").split("|")[0].strip().strip("`* ").strip()
                if id_re.match(first):
                    defined.add(first)
        # R 系列红线（`| **R15** | …`）
        for m in re.findall(r"^\|\s*\*\*(R\d{1,2})\*\*\s*\|", text, re.M):
            defined.add(m)
    return defined


# 反引号里的文件名引用（形如 `BEHAVIOR.md`）。历史上这些是活引用，文件被拆分／
# 删除后就变成"文字死链"——markdown 链接检查抓不到它，故单列一项。
BACKTICK_FILE = re.compile(r"`([A-Za-z0-9_./-]+\.md)`")
# 含这些词的行属于历史叙述（说明"从哪拆来""曾失效"），不算活引用，予以豁免。
HISTORICAL_HINTS = ("拆分", "来源", "失效", "历史", "曾经", "曾")


def check_backtick_file_refs(docs):
    """检查反引号包裹的 .md 文件名引用是否仍指向存在的文档。"""
    problems = []
    for rel, text in docs.items():
        base = os.path.dirname(os.path.join(ROOT, rel))
        for lineno, line in enumerate(text.splitlines(), 1):
            if any(h in line for h in HISTORICAL_HINTS):
                continue
            for name in BACKTICK_FILE.findall(line):
                cand = [
                    os.path.normpath(os.path.join(base, name)),
                    os.path.normpath(os.path.join(ROOT, name)),
                    # 规范库内部约定用裸文件名互指（见各篇页眉），故一并搜索
                    os.path.normpath(os.path.join(ROOT, "docs", "spec", name)),
                ]
                if not any(os.path.exists(c) for c in cand):
                    problems.append("%s:%d 引用了不存在的文档 `%s`" % (rel, lineno, name))
    return problems


def check_dangling_ids(docs, defined):
    """引用了但未定义的编号。"""
    problems = []
    pat = re.compile(r"(?<![\w-])((?:%s)-\d+)(?![\w-])" % "|".join(PREFIXES))
    rpat = re.compile(r"(?<![\w])R(\d{1,2})(?![\w])")
    for rel, text in docs.items():
        refs = set(pat.findall(text)) | {"R%s" % n for n in rpat.findall(text)}
        for ref in sorted(refs):
            if ref not in defined:
                problems.append("%s 引用了未定义的编号 %s" % (rel, ref))
    return problems


def check_duplicate_definitions(docs, defined):
    """同一编号被两处当作定义（违背"同一事实只在一处"）。"""
    counter = {}
    id_re = re.compile(r"^(?:%s)-\d+$" % "|".join(PREFIXES))
    head_re = re.compile(r"^#{2,4}\s+((?:%s)-\d+)\b" % "|".join(PREFIXES))
    for rel, text in docs.items():
        for line in text.splitlines():
            s = line.strip()
            hit = None
            m = head_re.match(s)
            if m:
                hit = m.group(1)
            elif s.startswith("|"):
                first = s.strip("|").split("|")[0].strip().strip("`* ").strip()
                if id_re.match(first):
                    hit = first
            if hit:
                counter.setdefault(hit, set()).add(rel)
    return [
        "%s 在 %s 两处被定义" % (k, " 与 ".join(sorted(v)))
        for k, v in sorted(counter.items())
        if len(v) > 1
    ]


def measure_baseline(full):
    """取实测基线：用例数、测试文件数、总覆盖率。"""
    total_cases = None
    n_files = len(glob.glob(os.path.join(ROOT, "tests", "*.py")))
    coverage_pct = None
    if full:
        out = subprocess.run(
            [sys.executable, "-m", "pytest", "tests/", "--collect-only", "-q"],
            capture_output=True,
            text=True,
            cwd=ROOT,
        ).stdout
        m = re.search(r"(\d+) tests? collected", out)
        total_cases = int(m.group(1)) if m else None
        subprocess.run([sys.executable, "-m", "coverage", "erase"], cwd=ROOT, capture_output=True)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "coverage",
                "run",
                "--source=bmmpy",
                "-m",
                "pytest",
                "tests/",
                "-q",
            ],
            cwd=ROOT,
            capture_output=True,
        )
        rep = subprocess.run(
            [sys.executable, "-m", "coverage", "report"], cwd=ROOT, capture_output=True, text=True
        ).stdout
        m2 = re.search(r"TOTAL\s+\d+\s+\d+\s+(\d+)%", rep)
        coverage_pct = int(m2.group(1)) if m2 else None
        subprocess.run([sys.executable, "-m", "coverage", "erase"], cwd=ROOT, capture_output=True)
    return total_cases, n_files, coverage_pct


def check_baseline_numbers(docs, total_cases, n_files, coverage_pct):
    """文档里出现的「总量级」数字必须彼此一致；--full 时与实测比对。"""
    found = {}
    pat_cases = re.compile(
        r"\|\s*\*\*(\d{4})\*\*\s*\||`(\d{4}) passed`|\*\*(\d{4}) passed\*\*|(\d{4}) 用例"
    )
    pat_files = re.compile(r"(\d) 个测试文件")
    pat_cov = re.compile(r"总 \*\*(\d{2})%\*\*|总覆盖率 \*\*(\d{2})%\*\*|\*\*总 (\d{2})%\*\*")
    for rel, text in docs.items():
        for line in text.splitlines():
            for group in pat_cases.findall(line):
                for g in group:
                    if g:
                        found.setdefault(int(g), set()).add(rel)
            for g in pat_files.findall(line):
                found.setdefault("files:%s" % g, set()).add(rel)
            for group in pat_cov.findall(line):
                for g in group:
                    if g:
                        found.setdefault("cov:%s" % g, set()).add(rel)

    problems = []
    case_nums = sorted(k for k in found if isinstance(k, int))
    if len(case_nums) > 1:
        detail = "; ".join(
            "%d←%s" % (n, ",".join(sorted(v))) for n, v in [(k, found[k]) for k in case_nums]
        )
        problems.append("文档中的用例总数不一致：%s" % detail)
    if total_cases is not None and case_nums and case_nums[0] != total_cases:
        problems.append("文档声明 %d 用例，pytest 实测 %d" % (case_nums[0], total_cases))

    file_nums = sorted(
        {int(k.split(":")[1]) for k in found if isinstance(k, str) and k.startswith("files:")}
    )
    if len(file_nums) > 1:
        problems.append("文档中的测试文件数不一致：%s" % file_nums)
    if total_cases is not None and file_nums and file_nums[0] != n_files:
        problems.append("文档声明 %d 个测试文件，实测 %d" % (file_nums[0], n_files))

    cov_nums = sorted(
        {int(k.split(":")[1]) for k in found if isinstance(k, str) and k.startswith("cov:")}
    )
    if len(cov_nums) > 1:
        problems.append("文档声明的总覆盖率不一致：%s" % cov_nums)
    if coverage_pct is not None and cov_nums and cov_nums[-1] != coverage_pct:
        problems.append("文档声明覆盖率 %d%%，coverage 实测 %d%%" % (cov_nums[-1], coverage_pct))

    return problems, found


def main():
    parser = argparse.ArgumentParser(description="bmmpy 规范库自检")
    parser.add_argument(
        "--full", action="store_true", help="重跑 pytest / coverage 取实测值做对账（较慢）"
    )
    args = parser.parse_args()

    docs = collect_docs()
    print("检查 %d 份文档：%s\n" % (len(docs), "、".join(sorted(docs))))

    defined = find_definitions(
        docs,
    )
    sections = [
        ("死链", check_dead_links(docs)),
        ("文字死链（反引号里的失效文档名）", check_backtick_file_refs(docs)),
        ("悬空编号（引用了但无定义）", check_dangling_ids(docs, defined)),
        ("重复定义（同一事实在两处）", check_duplicate_definitions(docs, defined)),
    ]

    total_cases, n_files, coverage_pct = measure_baseline(args.full)
    if args.full:
        print(
            "实测基线：用例 %s ｜ 测试文件 %s ｜ 覆盖率 %s%%\n"
            % (total_cases, n_files, coverage_pct)
        )
    problems, found = check_baseline_numbers(docs, total_cases, n_files, coverage_pct)
    sections.append(("基线数字漂移", problems))

    failed = 0
    for title, items in sections:
        if items:
            failed += 1
            print("✗ %s：%d 处" % (title, len(items)))
            for it in items[:20]:
                print("    %s" % it)
            if len(items) > 20:
                print("    …另有 %d 处" % (len(items) - 20))
        else:
            print("✓ %s：0 处" % title)

    print("\n已识别编号定义 %d 个 %s" % (len(defined), LEGACY_NOTE))
    if not args.full:
        print("提示：数字与实测的对账需 `--full`（会重跑 pytest 与 coverage）")
    print("结论：%s" % ("✅ 全部通过" if failed == 0 else "❌ %d 类问题待修" % failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
