# GateHouse (`harness-gate`)

[English](README.md) | [简体中文](README.zh-CN.md) | [文档总目录](docs/README.md) | [AI 编程接入指南](docs/guides/ai-coding.md)

**用 Rust 编写的配置驱动、fail-closed 项目验证与架构守门 CLI：**
`init -> verify -> 唯一项目裁决`。

> **当前正式版**：Core **v0.17.0** 已在 [GitHub Releases](https://github.com/musutrade/GateHouse/releases/tag/v0.17.0) 与 [crates.io（`harness-gate`）](https://crates.io/crates/harness-gate/0.17.0) 发布并验签——详见 [0.17.0 发布说明](docs/releases/0.17.0.zh-CN.md)、[公开核验回执](docs/releases/0.17.0-public-verification.md)与[发布状态台账](docs/release-status.md)。
> 核心引擎开发位于 **GateHouse**；外部采集器与生态预设位于 **[GateProbes](https://github.com/musutrade/GateProbes)**。

---

## 核心特性

- **Rust 核心 fail-closed 权威裁决**：内建敏感信息扫描与架构审计始终先于外部命令执行；必需证据缺失、过期或不可验证时一律阻断（`FAIL`），绝不降级假绿。
- **原生面向 AI 编程助手**：支持 `verify`/`step`/`hook --json` 结构化摘要、默认关闭的脱敏失败日志尾部 `--failure-tail-lines`、严格只读零副作用的 5 工具 stdio MCP 服务（`harness-gate mcp`）、幂等受管块 `AGENTS.md`/`CLAUDE.md` 生成器（`agent-guidance`）以及非权威局部文件诊断（`diagnose --file --json`）。
- **双链形式化验证决策内核**：核心分数比较、步骤/豁免/门禁裁决、策略聚合、债务防反弹、证据完备性、计划证书、并发调度、租约归属与适配器重放时间窗逻辑抽离为独立纯 Rust crate `gatehouse-verified-kernels`（`0.2.0`），通过 103 条 Lean 4 双向定理与 `Lean 4` + `nanoda_bin` 双核实证；在 Linux x86-64（AVX2）环境下，还可通过环境变量按需启用独立进程版 [Rattle Authority](tools/harness-gate/rattle-authority/README.md)（`GATEHOUSE_RATTLE_AUTHORITY` + `GATEHOUSE_RATTLE_AUTHORITY_SHA256`，支持 `enforce`/`shadow` 双模式与 Linux `memfd` 防 TOCTOU 密封执行，无需改动既有项目配置），获得端到端机器码 `.verdict` 校验。
- **确定性架构与依赖图审计**：`.harness-gate/audit.toml`（v2）同时支持词法级正则/白名单规则与可选 Cargo workspace 直接依赖边分层禁环审计（`[[dependency_rules]]` / `dependency-graph/v1`）。
- **语言无关编排模型**：执行流归 `flow.toml`，可选质量策略归 `quality.toml`；采集器只负责度量事实，Rust 核心掌控裁决与门槛。

---

## 安装

### 从 crates.io 安装

```bash
cargo install harness-gate --version 0.17.0 --locked
```

### 预编译二进制（带摘要与 Sigstore 校验的安装器）

可从 [v0.17.0](https://github.com/musutrade/GateHouse/releases/tag/v0.17.0) 直接下载 Linux（`x86_64`）、macOS（`x86_64` / `arm64`）、Windows（`x86_64`）二进制，或使用官方校验安装脚本：

```bash
curl --fail --show-error --location --proto '=https' --tlsv1.2 \
  -o /tmp/harness-gate-install.sh \
  https://raw.githubusercontent.com/musutrade/GateHouse/v0.17.0/install.sh
bash /tmp/harness-gate-install.sh --version v0.17.0
harness-gate --version
```

手工校验下载产物（`SHA256SUMS` + Sigstore）：

```bash
sha256sum --check SHA256SUMS
cosign verify-blob --signature harness-gate-linux-amd64.sig \
  --certificate harness-gate-linux-amd64.crt \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/musutrade/GateHouse/.github/workflows/release.yml@refs/tags/v0.17.0' \
  harness-gate-linux-amd64
```

### 从源码安装

```bash
git clone https://github.com/musutrade/GateHouse.git
cd GateHouse
cargo install --locked --path tools/harness-gate
```

---

## 安装与快速开始

### 第一步：60 秒纯执行快速上手

在任意 Git 仓库中，使用内置 `generic` 预设（或配合 GateProbes 外部预设 `--presets-dir` + `--execution-only`）初始化：

```bash
harness-gate init --preset generic --execution-only
harness-gate config check
harness-gate verify --plan --all --json
harness-gate verify --all --json --failure-tail-lines 20
```

`--execution-only` 仅生成 `flow.toml`、`audit.toml`、`secrets.toml` 与 `.gitignore`，省略 `quality.toml`，并在 JSON 摘要中明确报告 `quality.status = "not_configured"`（绝不伪造质量通过）。

### 第二步：接入 AI 编程助手（Claude Code / Codex / Cursor）

```bash
# 预览并幂等写入 AGENTS.md 或 CLAUDE.md 受管守则块
harness-gate agent-guidance --target AGENTS.md --dry-run

# 编辑期单文件快速诊断（非权威局部反馈）
harness-gate diagnose --file src/main.rs --json

# 启动严格只读 5 工具 stdio MCP 服务（零写入、零子进程、零联网）
harness-gate --project-root /path/to/repo mcp
```

完整客户端配置与推荐循环见 **[AI 编程接入指南](docs/guides/ai-coding.md)**。

### 第三步：按需启用可信质量门禁（可选）

当需要启用覆盖率（`>= 80%`）、CRAP（`<= 30`）与债务防反弹门禁时，可结合审阅过的 GateProbes 预设目录（`--presets-dir /path/to/GateProbes/presets`）初始化，阅读生成的 `QUALITY.md` 后运行 `harness-gate verify --profile ci --all`。详见 [docs/quality-workflow.md](docs/quality-workflow.md) 与 [docs/quality-presets.md](docs/quality-presets.md)。

---

## 工作模型

```text
Git 变更文件
  -> scope.rules（路径 -> component）
  -> 按 component + profile（hook / full / ci）匹配 steps
  -> 必选敏感信息扫描 + 架构审计（含可选 [[dependency_rules]] 依赖图审计）
  -> 项目自有构建 / lint / 测试命令（并行调度、超时控制、结果解析）
  -> 可选质量采集器 + 可信基线 + Rust 策略评估
  -> 唯一阻断裁决 + JSON / Markdown / 可选 HTML / JUnit 报告
```

---

## 命令总览

`harness-gate --help` 将命令分为四个清晰分组（**Daily Verification**、**Configuration & Diagnostics**、**Reports & Findings**、**Advanced & Operations**）。分组命令 `report <verify|dashboard|history|export>` 与 `cache clear` 与既有顶层命令 `report-*`、`cache-clear` 完全等价。

| 分组 | 命令 | 用途 |
| --- | --- | --- |
| 日常验证（Daily Verification） | `harness-gate verify`（别名 `check`） | 运行必选门禁、匹配步骤与可选质量评估（`--all`、`--staged`、`--base`、`--profile`、`--plan`、`--json`、`--failure-tail-lines N`）。 |
| 日常验证（Daily Verification） | `harness-gate hook` | 运行面向 pre-commit 的暂存区快速验证（`--json`、`--failure-tail-lines N`）。 |
| 日常验证（Daily Verification） | `harness-gate step <id>` | 在必选门禁通过后单独运行某一条 full 步骤（`--json`、`--failure-tail-lines N`）。 |
| 日常验证（Daily Verification） | `harness-gate scope` | 查看变更文件及命中的组件范围（`--json`）。 |
| 日常验证（Daily Verification） | `harness-gate secrets` | 扫描工作区或 `--staged` 敏感凭据，不回显明文（`--json` 含 `findings` 与 `details`）。 |
| 日常验证（Daily Verification） | `harness-gate audit` | 运行确定性架构规则与可选 Cargo `[[dependency_rules]]` 依赖图审计（`--json`）。 |
| 日常验证（Daily Verification） | `harness-gate diagnose --file <p>` | 局部单文件非权威诊断（`--json` 输出 `file-diagnostic/v1`）。 |
| 配置与诊断（Configuration & Diagnostics） | `harness-gate init` / `presets` | 初始化 `.harness-gate/` 配置（支持 `--execution-only`、`--preset`、`--presets-dir`、`--interactive`、`--plugin`）或列出预设。 |
| 配置与诊断（Configuration & Diagnostics） | `harness-gate config check` | 校验 `flow.toml`、`audit.toml`、`secrets.toml` 及可选 `quality.toml`（另含 `print`、`suggest`、`import`、`migrate`）。 |
| 配置与诊断（Configuration & Diagnostics） | `harness-gate doctor` | 检查声明的本机工具链与项目前置依赖（`--json`、`--strict`）。 |
| 配置与诊断（Configuration & Diagnostics） | `harness-gate explain <code>` | 查询任意失败码、CLI 错误码或 `HGCFG-*` 配置诊断码（`--list`、`--search`、`--json`）。 |
| 配置与诊断（Configuration & Diagnostics） | `harness-gate schema export` | 导出 `flow.schema.json` 或 `quality.schema.json`。 |
| 配置与诊断（Configuration & Diagnostics） | `harness-gate agent-guidance` | 预览（`--dry-run`）并交互式写入 `AGENTS.md` / `CLAUDE.md` 受管守则块。 |
| 配置与诊断（Configuration & Diagnostics） | `harness-gate mcp` | 默认严格只读 5 工具 MCP stdio 服务（`explain`、`config_check`、`verify_plan`、`config_suggest`、`scope_readonly`）；执行型工具默认关闭，需显式 `--allow-authorized-exec --execution-grant`（见[威胁模型与设计规范](docs/mcp-execution-and-suggest-apply.md)）。 |
| 报告与问题（Reports & Findings） | `harness-gate report <verify\|dashboard\|history\|export>` | 校验、查询、生成离线 HTML 看板或导出本地报告归档（完整保留顶层 `report-verify` / `report-dashboard` / `report-history` / `report-export`）。 |
| 报告与问题（Reports & Findings） | `harness-gate findings` / `parse-logs` | 将已完成报告转换为结构化 findings 或 SARIF（不重算策略），或提取 JSONL 追踪错误上下文。 |
| 高级与运维（Advanced & Operations） | `harness-gate cache clear` / `cache-clear` | 清理已认证的本地步骤缓存，保留未知或已修改文件。 |
| 高级与运维（Advanced & Operations） | `harness-gate cleanup` / `lifecycle-cleanup` | 回收遗留资源租约，或按精确 fence/invocation 回收保留的生命周期服务。 |
| 高级与运维（Advanced & Operations） | `harness-gate plugins` / `quality` / `adapter` / `compat` / `podman-capture` | 校验插件锁、调用高级质量/适配器/兼容接口或执行显式只读 Podman 证据采集。 |

离线 HTML 报告、自动历史归档、交互式初始化及外部 Git Hooks 细则见 **[报告、归档与 Hooks 指南](docs/guides/reports-and-history.md)**。

---

## 常见修复路径

遇到任何失败码，直接执行 `harness-gate explain <CODE>`（或 `harness-gate explain --list`）获取精确排查建议；完整注册表见 **[docs/failure-codes.md](docs/failure-codes.md)**：

| 类别 | 典型错误码 | 排查方向 |
| --- | --- | --- |
| 内建安全/架构门禁 | `SECRET_SCAN_FAILED`、`AUDIT_FAILED` | 移除明文凭据，或按 `review_context.json` 修复架构/依赖环违规。 |
| 步骤执行 | `STEP_FAILED`、`STEP_TIMED_OUT`、`PARSER_FAILED`、`STEP_CANCELLED` | 结合 `--failure-tail-lines 20` 或步骤日志排查失败原因与解析下限。 |
| 质量策略 | `QUALITY_BLOCKED`、`QUALITY_MEASUREMENT_ERROR` | 修复 CRAP/覆盖率超标或补齐缺失/过期的必需采集证据。 |
| 配置与 CLI 边界 | `HGCFG-*`、`E1000`–`E1401` | 运行 `harness-gate config check --format json` 修复配置项或路径边界。 |

---

## 文档导航

- **[文档总目录](docs/README.md)** — 按角色分流的完整文档索引。
- **[AI 编程接入指南](docs/guides/ai-coding.md)** — MCP、`AGENTS.md`、`diagnose`、`--json` 与脱敏日志尾部。
- **[配置参考（中文）](docs/configuration.zh-CN.md)** / **[Configuration Reference (EN)](docs/configuration.md)** — `flow.toml`、`audit.toml`（v2 + `[[dependency_rules]]`）、`secrets.toml` 与 [JSON Schema 目录](schema/README.md)。
- **[报告、归档与 Hooks 指南](docs/guides/reports-and-history.md)** — 离线 HTML 报告、热点、看板、自动历史归档与显式 Git Hooks。
- **[质量工作流与预设](docs/quality-workflow.md)** — 可选质量门禁、采集器、基线与 [GateProbes 插件独立安装指南](docs/quality/standalone-installation.md)。
- **[工程政策](docs/engineering-policy.md)** — fail-closed 权威红线、质量门槛（CRAP `<= 30`、覆盖率 `>= 80%`）与扩展边界。
- **[发布状态台账](docs/release-status.md)** 与 **[CHANGELOG](CHANGELOG.md)** — 正式版本清单、核验回执与迁移说明。

---

## 参与 GateHouse 开发

常规 Rust 编译与单元测试**无需**下载历史回归数据；完整回归与文档一致性检查通过 `tools/maintenance/test_data.py` 按需恢复并可随时清理（详见 [test-data/README.md](test-data/README.md) 与 [CONTRIBUTING.md](CONTRIBUTING.md)）：

```bash
# 本地快速 Rust 验证
cargo nextest run --manifest-path tools/harness-gate/Cargo.toml --locked
cargo clippy --manifest-path tools/harness-gate/Cargo.toml --locked --all-targets --all-features -- -D warnings
cargo fmt --manifest-path tools/harness-gate/Cargo.toml -- --check

# 完整文档与 Python 质量套件（需先恢复固定测试数据）
python3 tools/maintenance/test_data.py
python3 tools/quality/docs_consistency.py --pure --output /tmp/docs-check.json
python3 tools/quality/tests/run_core.py
python3 tools/maintenance/workspace_hygiene.py --clean
```

---

## 许可证

MIT License — 详见 [LICENSE](LICENSE)。
