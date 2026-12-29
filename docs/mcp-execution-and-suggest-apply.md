# Threat Model & Design Spec: Host-Authorized MCP Execution and Whitelisted Non-Interactive `config suggest --apply`

Status: **Implemented design & security specification** (GateHouse Issue #214 / #205 Milestone 3)

## Engineering Policy Impact

Normative engineering-policy semantics in [engineering-policy.md](engineering-policy.md) are **unchanged**.
Rust Core retains all fail-closed authority, threshold, ratchet, waiver, and host-authorization invariants.
Neither opt-in MCP execution nor whitelisted non-interactive repair can weaken gates, approve waivers, mutate baselines, or substitute for complete CI verification.

---

## 1. Trust Boundaries

| Principal / Zone | Trust Level | Authority & Constraints |
| --- | --- | --- |
| **Host / Operator** | Trusted | Launches `harness-gate` with explicit CLI flags, provisions host-owned grant/approval/key files strictly outside the untrusted workspace, and owns OS containment (see [execution-boundary.md](execution-boundary.md)). |
| **AI Agent / MCP Client** | Untrusted / prompt-injectable | Communicates only over JSON-RPC stdio. Cannot enable execution flags, choose workspace roots, supply shell commands, alter configs, or issue grants. |
| **Repository / Workspace** | Untrusted data | Source files, logs, `.harness-gate/*.toml`, comments, and diagnostics are untrusted data. Repository contents cannot authorize execution or place a valid execution grant. |
| **Rust Core (`harness-gate`)** | Fail-closed enforcer | Verifies canonical roots, symlink exclusion, grant/approval immutability, SHA-256 config snapshots, exact plan bindings, closed allowlists, and post-execution config integrity before and after every action. |

---

## 2. Threat Model & Mitigations

| Threat | Attack Vector | Fail-Closed Mitigation |
| --- | --- | --- |
| **Prompt injection via repo text or logs** | Malicious code comments, failing test logs, or step labels instruct the agent to run arbitrary commands, invoke `exec_verify` with altered args, or bypass checks. | Default `harness-gate mcp` is strictly read-only (5 tools, zero subprocesses/writes). Even when opted in, execution tools require exact host-issued `(grant_id, plan_digest, config_sha256)` + bound parameters, reject all unknown fields (`additionalProperties: false`), never accept raw commands/args/env/paths, and mark untrusted output with `untrusted_data` + credential/ANSI redaction. |
| **TOCTOU config or workspace mutation** | Config files (`flow.toml`, `audit.toml`, `secrets.toml`, `quality.toml`), workspace root, or grant/approval file are modified or swapped for symlinks after authorization. | Canonicalized, non-symlink workspace root, outside-workspace grant/key files, exact `grant_sha256`, exact per-file config SHA-256s + effective `configuration_digest`, and fresh in-memory `verify::inspection::build` plan recomputation are re-verified on **every** execution call; post-execution config snapshot checks fail closed with `CONFIG_MUTATED_DURING_EXEC` if any config file changed during execution. Non-interactive `config suggest --apply` retains cooperative `RepairLock`, re-reads & re-plans under lock, checks `source_sha256` and `target_sha256`, and re-verifies before atomic publish. |
| **Privilege escalation & arbitrary shell passthrough** | A crafted workflow step or MCP tool call tries to invoke `sh -c`, `cmd /c`, `powershell -Command`, `sudo`, `pkexec`, `nsenter`, or untrusted tool names. | Closed 4-tool execution vocabulary (`exec_verify`, `exec_step`, `exec_secrets`, `exec_audit`). Grant validation rejects any other tool name. `check_step_safety` rejects shell command passthrough flags (`sh`/`bash`/`dash`/`zsh`/`cmd`/`powershell`/`pwsh`), privilege-escalation binaries (`sudo`, `su`, `doas`, `pkexec`, `runas`, `chroot`, `nsenter`, `unshare`), and implicit network/package installers (`curl`, `wget`, `rustup`, `apt*`, `yum`, `dnf`, `brew`, `pip*`, `npm`/`npx`/`pnpm`/`yarn`, `cargo install/login/publish/yank`). |
| **Baseline / waiver / policy mutation** | Agent attempts to mutate baselines, self-approve waivers, run `cleanup`, or lower thresholds via MCP. | No execution MCP tool modifies configuration, baselines, waivers, or leases. `flow.toml` and optional `quality.toml` bytes are pinned by SHA-256 before and after execution. |
| **Untrusted repo-planted grant or key** | Attacker commits `.harness-gate/grant.json` or a symlink pointing outside the repo. | Both `--execution-grant` and `--execution-trusted-key` must be regular non-symlink files whose canonical paths do **not** start with the canonical workspace root. |
| **Heuristic config drift (Levenshtein-1)** | Non-interactive `config suggest --apply` guesses typo fixes for `parsers`, `steps`, `depends_on`, `policy.required_steps`, or environment variable names. | Non-interactive mode enforces a closed allowlist (`external-step-log-filename` for `HGCFG-INVALID-LOG` / `HGCFG-DUPLICATE-LOG` on external non-interpolated `steps[i].log` only), requires exact 1-for-1 match with a fresh re-plan, runs full `FlowConfig` validation, and proves structural TOML equivalence on every other field in the document. |
| **Replay / unbounded execution loops** | Compromised agent repeatedly triggers execution under one grant. | Every grant requires an RFC3339 `expires_at` timestamp in the future and a bounded `max_invocations` (`1..=64`); each call consumes one slot before launch. |

> [!NOTE]
> Process-group cleanup in Core is **not** an operating-system sandbox and does **not** provide complete descendant isolation; hosts requiring OS-level containment must establish it independently as documented in [execution-boundary.md](execution-boundary.md).

---

## 3. Opt-In Host-Authorized Execution MCP Tools

### 3.1 Disabled by Default

Running `harness-gate mcp` without explicit execution flags preserves the exact read-only Milestone 1 behavior:
- Exposes only `explain`, `config_check`, `verify_plan`, `config_suggest`, and `scope_readonly`.
- Zero disk writes, zero child processes, zero network access, zero nonce consumption.
- Any call to `exec_verify`, `exec_step`, `exec_secrets`, or `exec_audit` fails closed with JSON-RPC `-32602`.

### 3.2 Host CLI Opt-In

```bash
harness-gate --project-root /abs/canonical/repo mcp \
  --allow-authorized-exec \
  --execution-grant /host-protected/grant.json \
  [--execution-trusted-key /host-protected/key.json]
```

- `--allow-authorized-exec` and `--execution-grant <PATH>` are mutually required.
- Both `--execution-grant` and optional `--execution-trusted-key` must be regular, non-symlink files outside the canonical workspace root.
- If the grant carries a `signature` field, `--execution-trusted-key` is mandatory (unverified signatures are always rejected). Conversely, if `--execution-trusted-key` is passed, an unsigned grant is rejected.
- Ed25519 signature verification (`verify_strict`) covers:
  `b"harness-gate/mcp-execution-grant/v1\0" || canonical_compact_json(grant_without_signature)`.

### 3.3 Grant Schema (`mcp-execution-grant/v1`)

```json
{
  "schema": "mcp-execution-grant/v1",
  "grant_id": "host-grant-001",
  "workspace_root": "/abs/canonical/repo",
  "config_snapshot": {
    "config_path": ".harness-gate/flow.toml",
    "flow_sha256": "<64-hex>",
    "configuration_digest": "sha256:<64-hex>",
    "audit_sha256": "<64-hex>",
    "secrets_sha256": "<64-hex>",
    "quality_sha256": null
  },
  "allowed_tools": ["exec_verify", "exec_step", "exec_secrets", "exec_audit"],
  "plan_binding": {
    "profile": "full",
    "scope_mode": "all",
    "components": [],
    "execution_order": [
      "builtin.secret-scan",
      "builtin.architecture-audit",
      "project.diff-check"
    ],
    "allowed_steps": ["project.diff-check"],
    "secrets_mode": "working-tree",
    "plan_digest": "<64-hex>"
  },
  "expires_at": "2026-12-31T23:59:59Z",
  "max_invocations": 5
}
```

`plan_digest` is the lowercase hex SHA-256 of:
`b"harness-gate/mcp-plan-binding/v1\0" || canonical_compact_json({allowed_steps, allowed_tools, audit_sha256, components, config_path, configuration_digest, execution_order, flow_sha256, profile, quality_sha256, scope_mode, secrets_mode, secrets_sha256, workspace_root})` with sorted keys and sorted `allowed_steps`, `allowed_tools`, and `components`.

### 3.4 Authorized Tools & Strict Call Arguments

Only tools listed in `allowed_tools` are advertised in `tools/list` and callable via `tools/call`:

| Tool | Required Bound Arguments | Behavior |
| --- | --- | --- |
| `exec_verify` | `grant_id`, `plan_digest`, `config_sha256`, `profile`, `scope_mode`, optional `components`, optional `failure_tail_lines` (`0..=20`) | Re-verifies live authorization & plan, runs `verify::run_with_options`, returns sanitized `verification-result-summary/v1` wrapped in `mcp-exec-verify/v1`. |
| `exec_step` | `grant_id`, `plan_digest`, `config_sha256`, `step_id`, optional `failure_tail_lines` (`0..=20`) | Requires `step_id` in `allowed_steps`, runs mandatory built-in gates + single step, returns sanitized summary in `mcp-exec-step/v1`. |
| `exec_secrets` | `grant_id`, `plan_digest`, `config_sha256`, `mode` (`"working-tree"` \| `"staged"`) | Requires `mode == plan_binding.secrets_mode`, runs built-in secret scan without printing credential values, returns `mcp-exec-secrets/v1`. |
| `exec_audit` | `grant_id`, `plan_digest`, `config_sha256` | Runs deterministic architecture & optional `[[dependency_rules]]` audit silently, returns `mcp-exec-audit/v1`. |

Every output frame remains strictly bounded to 65,536 bytes with ANSI stripping and credential redaction, and Core writes zero non-JSON-RPC bytes to stdout.

---

## 4. Whitelisted Non-Interactive `config suggest --apply`

### 4.1 Default Interactive Mode Unchanged

`harness-gate config suggest --apply` (without `--non-interactive`) remains 100% unchanged: it requires terminal stdin/stderr, rejects `--format json`, prompts `[y/N]`, acquires `.FILENAME.repair.lock`, validates, and publishes atomically.

### 4.2 Offline Approval Binding (`config-suggest-approval/v1`)

`harness-gate config suggest --format json` emits an additive `non_interactive_approval` object **only** when every diagnostic in `flow.toml` is resolved by the closed semantics-preserving allowlist and passes both full workflow validation and the structural TOML equivalence proof:

```json
{
  "schema": "config-suggest-approval/v1",
  "root": "/abs/canonical/repo",
  "file": ".harness-gate/flow.toml",
  "source_sha256": "<64-hex>",
  "edits": [
    {
      "rule": "external-step-log-filename",
      "diagnostic_id": "HGCFG-INVALID-LOG",
      "field": "steps[0].log",
      "start": 412,
      "end": 426,
      "replacement": "\"step-0-repaired.log\""
    }
  ],
  "target_sha256": "<64-hex>"
}
```

### 4.3 Non-Interactive Application & Semantics-Preservation Allowlist

```bash
harness-gate --project-root /abs/canonical/repo config suggest \
  --apply --non-interactive --approval /path/to/approval.json [--format json]
```

Before writing a single byte, `src/config/suggestions/apply.rs` enforces all of the following fail-closed checks:
1. Canonicalized, symlink-free project root and target config path containment (`validate_path`).
2. Approval file is a regular non-symlink file (`<= 64 KiB`) whose canonical path resides strictly **outside** the canonical project root (rejecting repo-planted approvals and symlinked parent directories pointing into the workspace), parsed as strict JSON with duplicate-key and unknown-field rejection.
3. Exact `(root, file)` match against canonical project root and repository-relative config path.
4. Closed allowlist check: every edit must declare `rule = "external-step-log-filename"`, `diagnostic_id` in `{"HGCFG-INVALID-LOG", "HGCFG-DUPLICATE-LOG"}`, and `field = "steps[<idx>].log"` for an external non-interpolated step. Heuristic or Levenshtein-1 edits targeting `parsers`, `steps[i].id`/`program`/`args`/`depends_on`, `policy.required_steps`, or environment variable names are **strictly forbidden**.
5. Cooperative `RepairLock::acquire(&path)` before reading source bytes.
6. Exact `source_sha256` match against freshly read `flow.toml` bytes (detects stale-hash / TOCTOU drift).
7. Fresh in-memory re-plan (`plan(&source, &path, &root)`) must produce the exact same allowlisted `edits` list and `target_sha256` 1-for-1.
8. Full `FlowConfig::from_source_with_diagnostics` validation on the candidate replacement.
9. Structural TOML equivalence proof (`verify_semantics_preserved`) verifying that every key and value in the document outside the allowlisted external `steps[i].log` string literals is identical.
10. Atomic publication via `publish()` (temp file in parent directory, preserved permissions, `sync_all()`, final path/symlink & source re-check, atomic persist).
