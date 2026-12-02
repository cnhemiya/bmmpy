# bmmpy 规范总索引

| 项 | 值 |
| :-- | :-- |
| 版本 | V4.0（规范库拆分版） |
| 更新 | 2026-12-03 |
| 维护责任 | **本目录下全部规范文档由 AI 负责维护**（人类只做裁决与验收）；维护规约见 §5 |

> 本文件**只做索引与概要**，不含细则。细则按主题拆到 [`docs/spec/`](docs/spec/)。
> 拆分是**逐字搬运**，未改写内容；由 `scripts/spec_guard.py` 校验零丢失、死链与编号悬空。

---

## 1 三十秒上手

| 你要做的事 | 先读哪篇 |
| :-- | :-- |
| 写任何代码之前 | [`docs/spec/security-redlines.md`](docs/spec/security-redlines.md)（16 条红线） |
| 要改动对外行为 | [`docs/spec/behavior-changes.md`](docs/spec/behavior-changes.md) ＋ [`docs/spec/issue-ledger.md`](docs/spec/issue-ledger.md) |
| 想知道某功能"应该"是什么行为 | [`docs/spec/behavior-contracts.md`](docs/spec/behavior-contracts.md) |
| 准备提交 | [`AGENTS.md`](AGENTS.md) §5 的 checklist ＋ [`docs/spec/git-workflow.md`](docs/spec/git-workflow.md) |
| 环境跑不起来／装不上依赖 | [`docs/spec/environment-setup.md`](docs/spec/environment-setup.md)（含 3 个**已知环境陷阱**） |
| 要加测试或做安全审查 | [`docs/spec/review-process.md`](docs/spec/review-process.md)（变异注入四条硬要求） |

## 2 文档地图

| 文件 | 承载内容 | 编号前缀 |
| :-- | :-- | :-- |
| [`SPEC.md`](SPEC.md)（本文） | 索引、概要、编号体系、当前基线、维护规约 | — |
| [`docs/spec/environment-setup.md`](docs/spec/environment-setup.md) | Python 版本、依赖与 extras、工具安装、**环境陷阱**、门禁基线 | — |
| [`docs/spec/code-standards.md`](docs/spec/code-standards.md) | 代码规范（PEP 8／注解／中文 Docstring）与设计约束 | — |
| [`docs/spec/security-redlines.md`](docs/spec/security-redlines.md) | 16 条开发红线（每条附事故来源与验证方法）＋ 可运行的 AST 扫描脚本 | `R1`–`R16` |
| [`docs/spec/git-workflow.md`](docs/spec/git-workflow.md) | diff 三条铁律、行尾规范化、commit 拆分、push 规则 | — |
| [`docs/spec/review-process.md`](docs/spec/review-process.md) | 安全审查流程、**变异注入四条硬要求**、判定纪律、禁止的验证方式 | — |
| [`docs/spec/module-map.md`](docs/spec/module-map.md) | 模块规模、覆盖率、测试映射表 | — |
| [`docs/spec/behavior-contracts.md`](docs/spec/behavior-contracts.md) | 术语、对外行为契约、兼容性基线（公有成员面、argv 形状门槛） | `C-xx` |
| [`docs/spec/behavior-changes.md`](docs/spec/behavior-changes.md) | 已接受的对外行为变更（含破坏点与调用方自查项） | `AC-xx` |
| [`docs/spec/known-limitations.md`](docs/spec/known-limitations.md) | 已知限制（有意接受、不修） | `KL-xx` |
| [`docs/spec/issue-ledger.md`](docs/spec/issue-ledger.md) | 未收口安全项、测试补强批次新发现（含**逐条状态**）、待真机/Windows 取证 | `OPEN-xx`／`NEWP-xx`／`TBD-xx` |
| [`AGENTS.md`](AGENTS.md) | AI 专用：决策台账（已定不许重复提案）、必跑命令、防错清单 | — |
| `pyproject.toml` | 依赖与工具配置，**注释里写明每条配置的实测依据** | — |
| `tests/` | 9 个测试文件、1270 用例；每个文件头部列出它锁死的缺陷编号 | — |

**同一事实只在一处描述。** 需要在他处提及时，只写编号（`R5`、`AC-03`、`KL-02`…），不要复述内容。

## 3 编号体系（跨文档引用的唯一凭据）

| 前缀 | 含义 | 定义在 | 生命周期 |
| :-- | :-- | :-- | :-- |
| `C-xx` | 对外行为契约（不可破坏的基线） | `behavior-contracts.md` | 长期有效 |
| `AC-xx` | 已接受的对外行为变更 | `behavior-changes.md` | 变更生效后长期保留 |
| `KL-xx` | 已知限制（有意接受、不修） | `known-limitations.md` | 长期有效 |
| `OPEN-xx` | 尚未收口的安全项 | `issue-ledger.md` | 收口后置"已修"并保留条目 |
| `NEWP-xx` | 测试补强批次新发现（含逐条修复状态） | `issue-ledger.md` | 同上 |
| `TBD-xx` | 待真机／Windows 取证事项 | `issue-ledger.md` | 取证后转 `AC`／`KL` 或关闭 |
| `R1`–`R16` | 安全红线，违反即不予合并 | `security-redlines.md` | 只增不改编号 |

**历史审查编号**（`F-xx`／`S-xx`／`H-xx`／`P-xx`／`R-xx`，来自 2026-12 那轮审计）已不再新增，仅在测试文件头部与 commit message 中作为溯源出现；新条目一律使用上表前缀。

## 4 当前基线（只许变好，禁止为清零而放宽）

```
pytest 1270 passed | flake8 0 | black 21 files unchanged | mypy 3 errors（CI 口径 Success）
compileall OK | wheel 可构建 | 红线 AST 扫描全 0 | 总覆盖率 83% | .part 残留 0
spec_guard --full：死链 0 / 文字死链 0 / 悬空编号 0 / 重复定义 0 / 数字漂移 0
```

完整命令与口径在 [`docs/spec/environment-setup.md`](docs/spec/environment-setup.md)。
`keycode.py`／`bmmimage.py` 的 0% 是**主动决定不测**，理由写在 [`docs/spec/module-map.md`](docs/spec/module-map.md) 表末——不要用镜像测试去"补齐"覆盖率。

**基线数字改动后必须同步三处**：`docs/spec/environment-setup.md`、`docs/spec/module-map.md`、`AGENTS.md` §2。跑 `python3 scripts/spec_guard.py` 会自动对账（见 §5）。

## 5 维护规约（AI 必读）

### 5.1 谁改
本目录及本文件由 **AI 维护**：新增条目、更新状态、校准数字、清理死链都是 AI 的职责。**人类只负责裁决"改不改"和验收**。AI 不得为了文档"好看"而删除历史条目或弱化既有约束。

### 5.2 新增条目
1. 在**对应主题篇**追加，取该前缀**下一个未用编号**；已关闭的编号**不得复用**。
2. 一条一事实。行为变更必须写全四段：影响接口／变更前／变更后／**对调用方的破坏点**（含调用方自查方法）。
3. **改代码之前先登记 `AC-xx`**——这是红线，不是流程偏好（依据见 `security-redlines.md` 与 `AGENTS.md`）。

### 5.3 关闭与废弃条目
标注 `✅ 已修`＋日期＋依据（`AC-xx` 或 commit），**保留条目本身**。`AC-xx` 条目**一经写入不得删除**，只能标注废弃日期与替代方案——调用方需要一条连续的变更脉络。台账的价值在于"当年为什么这么决定"。

### 5.3b 明确不写进规范库的内容
**提交状态快照、修复批次号、审查过程叙述**一律不进 `docs/spec/`——它们会随下一次提交立即失效或腐化，应写进 commit message 或 PR 描述。（本轮真实教训：`SPEC.md` 尾部曾写"四文件含未提交改动"，改一轮就变成 7 改 5 增，全然是错的。）

### 5.3c 规范与行为记录的分工
某条事实若**同时**是"对外行为"与"编码禁止项"（例如"禁止 `shell=True`"），**各说一次、互相以编号引用**：
- `docs/spec/behavior-*.md` 只写**对外后果**（调用方会观察到什么）；
- `docs/spec/security-redlines.md` 只写**禁止条款与验证命令**。
不得在两处复述同一内容。

### 5.4 状态不许超前
文档只能描述**已验证的事实**。未复验的修复一律写"修复中"，不得写"已修"。（本轮真实教训：索引里先把三项标成"已修"，而负责实现的 agent 尚未交付。）

### 5.5 每次改完必跑（可执行门禁）

```bash
python3 scripts/spec_guard.py            # 死链 + 悬空编号 + 基线数字对账
python3 scripts/spec_guard.py --full     # 附带重跑 pytest 取实测用例数（慢）
```

它检查的正是本项目历史上真实失守过的三类问题：编号在测试文件与台账间漂移、手写数字滞后于实测、文档互链断裂。

### 5.6 拆分与合并
再拆分时须保持：章节**原始编号不变**（正文存在 `§x.y` 形式引用）、每篇顶部有指向本文的页眉、`spec_guard.py` 通过。
