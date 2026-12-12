# revkit 立项卡（PROJECT.md）

更新时间：2026-12-12
定位：**给 AI Agent 的逆向取证工具箱** —— 一个入口，所有输出都是可校验的结构化 JSON。

---

## 1. 先把话说清楚：什么容易、什么不容易

"把最厉害的逆向工具接起来" —— **这确实不难**，`subprocess` 调 ghidra/rizin/objdump/frida 就完事了。
难的是另外三件，也正好是 REA 真正的护城河：

| 难点 | 说明 | 我们怎么做 |
|---|---|---|
| **输出要能被 AI 直接消费** | 原始工具输出是给人看的：ANSI 色、表格、段落、无 schema。AI 吃进去要每次重新猜结构 | 所有命令 `--json` 输出固定 schema `revkit/1` |
| **必须自陈局限** | 工具最危险的行为是"看起来成功了"。截断、跳过、不支持，全都要显式标出来 | 每个结果必带 `coverage` + `limitations`，不允许默认 complete |
| **上下文预算** | 一个 PE 的导入表就能撑爆上下文 | 默认输出摘要 ≤4KB，详情用 `--detail` 分页 |

> 所以本项目不拼"接了谁"，只拼"**AI 拿到结果后能不能直接决策**"。

---

## 2. 与 REA 的差异（不模仿，做另一条边）

| 维度 | REA | revkit（本项目） |
|---|---|---|
| 形态 | 商业级深度分析，Ghidra/Hopper/Frida/GDB 全挂 | 薄工具层，零依赖优先 |
| 依赖 | 需要各引擎安装 | **M0 纯 Python 标准库，拷贝即用** |
| 输出 | 完整 Evidence bundle（重） | 固定 schema + 摘要优先（轻） |
| 目标用户 | 人类分析师 + Agent | **只服务 Agent**（字段命名按 LLM 好读来定） |
| 后端 | 必须有 | 可选，有就用、没有就降级并明说 |

一句话：**REA 是"全套装备"，revkit 是"Agent 的第一条命令"**。

---

## 3. 三条不可妥协的原则

1. **Schema 稳定**：`revkit/1` 一旦发布，字段只增不删不改义。
2. **自陈局限**：`coverage.overall ∈ {complete, partial, unknown}` 必填；`limitations[]` 只要有就写。
3. **可复算**：每条结论必须带位置（文件偏移 / VA / 行号），别人能自己验证。

---

## 4. MVP-0 能力（今天就能跑，纯标准库）

```
revkit detect                 # 探测本机有哪些逆向工具/版本，输出 JSON
revkit hash   FILE            # sha256 + size + magic + 格式判定
revkit triage FILE            # 一页式画像：格式/架构/入口/关键特征/建议下一步
revkit strings FILE           # 提取字符串（带偏移，可过滤 minlen）
revkit pe     FILE            # PE 头/节表/导入 DLL 列表
revkit elf    FILE            # ELF 头/节表
revkit report FILE --out X    # 汇总为一份 AI 可直读的 JSON
```

统一输出：

```json
{
  "schema": "revkit/1",
  "tool": "revkit triage",
  "artifact": { "path": "...", "sha256": "...", "size": 0, "kind": "pe32+" },
  "summary": { "...": "人类/模型一眼能读的关键结论" },
  "observations": [ { "kind": "...", "at": "file+0x1a0", "value": "..." } ],
  "coverage": { "overall": "partial", "missing": ["imports", "debug_symbols"] },
  "limitations": ["未解析重定位表"],
  "next_probes": ["revkit strings --minlen 8", "外部后端: rizin -qc 'aaa;iI'"]
}
```

`next_probes` 是关键设计：**每次输出都告诉 Agent 下一步该做什么**，而不是让它自己猜。

---

## 5. 里程碑

- **M0（今天）**：骨架 + detect/hash/triage/strings，纯标准库，本地可跑
- **M1**：PE/ELF 解析细化（节表、导入、架构、入口）
- **M2**：可选后端矩阵（objdump / rizin / ghidra headless），缺失则降级并在 limitations 里写明
- **M3**：MCP server（stdio），把每个子命令暴露成 tool，schema 直接做 inputSchema
- **M4**：schema 冻结 + README/示例 + v0.1.0 release

---

## 6. 目录结构（M0）

```
revkit/
├── PROJECT.md          # 本文件
├── README.md           # 对外说明（含 3 条示例输出）
├── LICENSE             # MIT
├── .gitignore
├── revkit.py           # 单文件 CLI，纯标准库
├── examples/
│   └── sample-output.json
└── docs/
    └── SCHEMA.md       # revkit/1 字段定义
```

---

## 7. 发布清单（GitHub）

- [ ] README：一句话定位 + 3 条真实输出 + 安装（下载即用）+ 局限声明
- [ ] LICENSE：MIT
- [ ] 仓库名：`revkit`（备选 `revkit-ai`）
- [ ] topics：`reverse-engineering` `ai-agents` `mcp` `binary-analysis` `json-schema`
- [ ] 首个 release：v0.1.0，附 `revkit.py` 单文件

---

## 8. 已知风险

1. **名字撞车**：发布前搜一下 GitHub 有没有同名（本地 DNS 可能挡住，用 web_search）。
2. **"工具集合"没有说服力**：README 不要写"集成了 N 个工具"，要写"AI 拿到一条命令就能继续干活"。
3. **范围膨胀**：M0 只做 6 个命令，别一上来接 Ghidra。
