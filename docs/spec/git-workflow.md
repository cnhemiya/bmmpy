# Git 规范：对比、提交、推送

> **本文档是 bmmpy 规范库的一部分。** 总索引与编号映射见 [`SPEC.md`](../../SPEC.md)。
> 章节编号沿用拆分前的原始编号（正文中的 `§x.y` 引用据此解析），故本篇不一定从 1 开始。
> 来源：`SPEC.md` §5｜拆分日期：2026-12-03｜内容未改写，仅调整文档级链接。

---

## 5 Git 规范

### 5.1 文件对比（三条铁律）

```bash
# ① 必须加这两个参数：全局 git 若配了 external diff（如 meld），否则直接失败
git --no-pager diff --no-ext-diff

# ②（过渡期）涉 bmmpy/bmminput.py 必须加 --ignore-cr-at-eol：
#    该文件 index 与工作区两侧都还是 CRLF，而 .gitattributes 已声明 eol=lf，
#    否则 git diff 会把它虚报成整文件重写（曾显示 573 行，真实改动常为个位数行）
git --no-pager diff --no-ext-diff --ignore-cr-at-eol --numstat -- bmmpy/bmminput.py

# ③ 行长统计按 Unicode 字符，不按字节
#    awk length / wc 对中文按字节计（1 汉字 = 3 字节），与 flake8 E501 口径不一致
```

**证明改动范围时，`--numstat` 单独不够**：`tests/` 整个目录是 **untracked**，测试文件根本不出现在 `numstat` 里。必须补 `git status --short -- <路径>` 或 mtime 排序自证。

### 5.2 提交（commit）

1. **一个 commit 一件事**，按 Conventional Commits 写：`fix(bmmhttp): ...`、`test(adbutils): ...`、`docs(spec): ...`、`chore: ...`。
2. **行尾规范化必须单独成 commit**，且建议先于功能提交合并：
   ```bash
   git add --renormalize . && git commit -m "chore: normalize line endings to LF"
   ```
   它会同时改写 `bmmpy/bmminput.py` 与 `README.md` 的字节内容（两者 index 侧均为 CRLF，`git ls-files --eol` 实测）。**混提会让这两个文件以"整文件重写"的姿态污染 diff。**
3. commit message 的正文要写**为什么**和**怎么验**，并粘 §1.4 四条命令的真实输出。
4. **不得提交**：`/tmp` 探针脚本、`.part` 残留、`__pycache__`、任何 `# type: ignore` 类消错注释、临时 `pyc`。提交前跑一次：
   ```bash
   find . -name "*.part" -o -name "__pycache__" -o -name "*.pyc" | grep -v "^./.git" || true
   ```
5. **新增或修改对外可观察行为**的 commit，必须同时改 `docs/spec/behavior-*.md`（`AC-xx`／`KL-xx`），否则不予合并。

### 5.3 推送（push）

当前远端：`github → git@github.com:cnhemiya/bmmpy.git`，分支 `master`。

1. **禁止对 `master` 强推**（`--force`／`--force-with-lease` 均不得用于 `master`）。需要改写历史时另开分支。
2. 推送前必须满足：§1.4 七条门禁全绿 + §4.1 AST 扫描全 0 + 工作区无未纳入的临时文件。
3. 本地 `setuptools` 为 66.1.1 而构建要求 `>=77`：推送前用**默认构建隔离**验证包能构建（不要用 `--no-build-isolation`）。
4. 首次推送新分支用 `git push -u origin <branch>`；不要盲目 `git push`（当前仓库无 upstream 跟踪约定，显式写出远端与分支）。
5. 推送后本地与远端应无差异：`git status -sb` 输出不含 `[ahead`／`[behind`。
