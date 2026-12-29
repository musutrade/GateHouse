# AI Coding Workflow Guide / AI 编程接入指南

`harness-gate` (`v0.15.2+`) is designed to work seamlessly with AI coding
assistants (Claude Code, Codex, Cursor, Windsurf, etc.) while keeping every
blocking gate fail-closed in Rust.

`harness-gate`（`v0.15.2+`）原生面向 AI 编程助手设计：在保持 Rust 核心 fail-closed 裁决的同时，提供低噪音、结构化、只读安全的接入闭环。

---

## 1. 60-Second Execution-Only Setup / 60 秒纯执行接入

Start without provisioning quality packs or baselines (`--execution-only`
generates `flow.toml`, `audit.toml`, `secrets.toml`, and `.gitignore`, and
explicitly reports `quality.status = "not_configured"` rather than fabricating
a quality pass):

```bash
# Built-in generic preset (Git whitespace + mandatory secret scan & audit)
harness-gate init --preset generic --execution-only

# Or with a reviewed external GateProbes preset (e.g., rust-api)
harness-gate init --preset rust-api --presets-dir /path/to/GateProbes/presets --execution-only

harness-gate config check
harness-gate verify --plan --all --json
harness-gate verify --all --json
```

---

## 2. Generate Managed Rules for Agents (`AGENTS.md` / `CLAUDE.md`)

Preview and idempotently insert a managed Harness-Gate workflow block into your
repository's `AGENTS.md` or `CLAUDE.md` without overwriting your own notes:

```bash
# Preview exact diff (zero writes)
harness-gate agent-guidance --target AGENTS.md --dry-run

# Interactively review and apply to AGENTS.md or CLAUDE.md
harness-gate agent-guidance --target AGENTS.md
harness-gate agent-guidance --target CLAUDE.md
```

---

## 3. Connect the Strictly Read-Only MCP Server (`harness-gate mcp`)

`harness-gate mcp` speaks newline-delimited JSON-RPC over stdio with **zero
side effects** (no file writes, no child processes, no network access, no nonce
consumption). It exposes 5 read-only tools:

| Tool | Purpose |
| --- | --- |
| `explain` | Look up any machine failure (`QUALITY_BLOCKED`), CLI (`E1401`), or config diagnostic (`HGCFG-*`) code. |
| `config_check` | Validate `.harness-gate/` flow and optional quality config and return structured diagnostics. |
| `verify_plan` | Preview which components and steps would run for a given scope/profile. |
| `config_suggest` | Return read-only configuration improvement suggestions. |
| `scope_readonly` | Map changed files to repository components without executing steps. |

Example MCP client configuration:

```json
{
  "mcpServers": {
    "harness-gate": {
      "command": "harness-gate",
      "args": ["--project-root", "/abs/path/to/your-repo", "mcp"]
    }
  }
}
```

### Opt-In Host-Authorized Execution MCP Tools (Disabled by Default)

For host-supervised workflows that explicitly authorize plan-bound execution (`exec_verify`, `exec_step`, `exec_secrets`, `exec_audit`), the host may pass `--allow-authorized-exec --execution-grant /host-protected/grant.json` (and optional `--execution-trusted-key /host-protected/key.json`) outside the untrusted workspace. Any workspace, config snapshot, or plan mutation invalidates authorization fail-closed; arbitrary shell passthrough, privilege escalation, implicit network installs, and baseline/waiver mutations are strictly forbidden. See the full threat model and `mcp-execution-grant/v1` specification in [mcp-execution-and-suggest-apply.md](../mcp-execution-and-suggest-apply.md).

---

## 4. Fast Edit-Loop Diagnostics (`diagnose --file --json`)

While editing a single file, an agent can run a fast, partial, non-authoritative
check (emits `file-diagnostic/v1` with `authoritative: false, partial: true`,
never writes reports or runs external steps):

```bash
harness-gate diagnose --file src/service.rs --json
```

Use `diagnose` for fast feedback during editing, then run `verify` for the
authoritative project decision.

---

## 5. Structured Verification Summaries & Redacted Failure Tails

All three execution entrypoints support `--json` (schema
`verification-result-summary/v1`) and opt-in bounded, secret-redacted log tails
via `--failure-tail-lines <N>` (default `0`):

```bash
# Full verification with up to 20 redacted tail lines per failing step
harness-gate verify --all --json --failure-tail-lines 20

# Single step or pre-commit staged hook
harness-gate step api.test --json --failure-tail-lines 20
harness-gate hook --json --failure-tail-lines 10

# Secret scan with structured locations alongside findings
harness-gate secrets --json
```

When a command fails before invocation (e.g., invalid config), the JSON summary
still returns a structured `command_error` and `suggested_next_commands` so the
agent knows the exact recovery command.

---

## 6. Cargo Workspace Dependency Graph Audit (`[[dependency_rules]]`)

In `.harness-gate/audit.toml` (schema v2), you can optionally add
`[[dependency_rules]]` to enforce deterministic package layering and cycle-free
direct dependencies across a Cargo workspace using a `dependency-graph/v1`
artifact (no regex fallback). See [configuration.md](../configuration.md) /
[configuration.zh-CN.md](../configuration.zh-CN.md) for the full field schema.

---

## 7. Recommended Agent Loop

1. **Inspect** via MCP (`verify_plan`, `config_check`) or `harness-gate verify --plan --all --json`.
2. **Edit** code and optionally run `harness-gate diagnose --file <path> --json`.
3. **Verify** with `harness-gate verify --all --json --failure-tail-lines 20`.
4. **Diagnose** any failure code via MCP `explain` or `harness-gate explain <CODE> --json`.
