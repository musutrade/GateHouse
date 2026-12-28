#![cfg(unix)]

#[path = "common/schema.rs"]
mod schema_validator;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

const FLOW_TEMPLATE: &str = r#"
version = 2
[project]
name = "file-diag-fixture"
default_profile = "full"
hook_profile = "hook"
[paths]
reports = ".harness-gate/reports"
audit_config = ".harness-gate/audit.toml"
secrets_config = ".harness-gate/secrets.toml"
[scope]
unmatched = "__UNMATCHED__"
[[scope.rules]]
patterns = ["core/**"]
components = ["core"]
[[scope.rules]]
patterns = ["api/**"]
components = ["api"]
[[scope.rules]]
patterns = ["ui/**"]
components = ["ui"]
[[scope.rules]]
patterns = [".harness-gate/**"]
components = ["core", "api", "ui"]
[scope.impact]
version = 1
[scope.impact.inputs]
"graph.pin" = "__PIN_SHA256__"
[scope.impact.dependencies]
core = []
api = ["core"]
ui = []
support = []
[[steps]]
id = "support.setup"
label = "setup"
component = "support"
profiles = ["full", "hook"]
program = "true"
args = []
cwd = "{root}"
log = "setup.log"
timeout_secs = 5
[[steps]]
id = "core.check"
label = "core check"
component = "core"
profiles = ["full", "hook"]
program = "sh"
args = ["check.sh"]
cwd = "{root}"
log = "core.log"
timeout_secs = 5
[[steps]]
id = "api.check"
label = "api check"
component = "api"
profiles = ["full", "hook"]
depends_on = ["support.setup"]
program = "true"
args = []
cwd = "{root}"
log = "api.log"
timeout_secs = 5
[[steps]]
id = "ui.check"
label = "ui check"
component = "ui"
profiles = ["full"]
program = "true"
args = []
cwd = "{root}"
log = "ui.log"
timeout_secs = 5
"#;

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn gate(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

fn parse_valid_diagnostic(output: &Output) -> Value {
    let val: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout: {e}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    schema_validator::validate_file_diagnostic(&val)
        .unwrap_or_else(|err| panic!("schema validation failed: {err}\nval={val}"));
    assert_eq!(val["schema"], "file-diagnostic/v1");
    assert_eq!(val["authoritative"], false);
    assert_eq!(val["partial"], true);
    assert_eq!(val["ci_eligible"], false);
    assert!(val["verification_result"].is_null());
    val
}

fn fixture(unmatched: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    let init = gate(dir.path(), &["init", "--preset", "generic"]);
    assert!(init.status.success());
    let pin_content = "impact-graph-v1\n";
    let pin_hash = format!("{:x}", Sha256::digest(pin_content.as_bytes()));
    fs::write(dir.path().join("graph.pin"), pin_content).unwrap();
    fs::write(
        dir.path().join(".harness-gate/flow.toml"),
        FLOW_TEMPLATE
            .replace("__UNMATCHED__", unmatched)
            .replace("__PIN_SHA256__", &pin_hash),
    )
    .unwrap();
    fs::create_dir_all(dir.path().join("core")).unwrap();
    fs::create_dir_all(dir.path().join("api")).unwrap();
    fs::create_dir_all(dir.path().join("ui")).unwrap();
    fs::write(dir.path().join("core/lib.rs"), "pub fn a() {}\n").unwrap();
    fs::write(dir.path().join("api/main.rs"), "fn main() {}\n").unwrap();
    fs::write(dir.path().join("ui/app.ts"), "export const x = 1;\n").unwrap();
    fs::write(dir.path().join("check.sh"), "exit 0\n").unwrap();

    git(dir.path(), &["init", "--quiet"]);
    git(dir.path(), &["config", "user.name", "Diag Test"]);
    git(
        dir.path(),
        &["config", "user.email", "diag@example.invalid"],
    );
    git(dir.path(), &["config", "commit.gpgsign", "false"]);
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "--quiet", "-m", "initial"]);
    dir
}

#[test]
fn bounded_multi_file_impact_consumer_and_dependency_closure() {
    let dir = fixture("fail");

    // 1. Leaf component ui -> bounded (only ui + mandatory built-in gates!)
    let out = gate(dir.path(), &["diagnose", "--file", "ui/app.ts", "--json"]);
    assert!(out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "bounded");
    assert_eq!(val["affected_components"], json!(["ui"]));
    let step_ids: Vec<&str> = val["selected_steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        step_ids,
        vec![
            "builtin.secret-scan",
            "builtin.architecture-audit",
            "ui.check"
        ]
    );
    assert_eq!(val["not_executed"], json!(step_ids));
    assert!(!dir.path().join(".harness-gate/reports").exists());

    // 2. Shared core -> expands via scope.impact to api AND via depends_on to support.setup!
    let out = gate(
        dir.path(),
        &[
            "diagnose",
            "--file",
            "core/lib.rs",
            "--file",
            "ui/app.ts",
            "--json",
        ],
    );
    assert!(out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "expanded");
    assert_eq!(val["affected_components"], json!(["api", "core", "ui"]));
    assert_eq!(
        val["impact_chains"],
        json!([{"component": "api", "chain": ["core", "api"]}])
    );
    let step_ids: Vec<&str> = val["selected_steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert!(step_ids.contains(&"support.setup"));
    assert!(step_ids.contains(&"core.check"));
    assert!(step_ids.contains(&"api.check"));
    assert!(step_ids.contains(&"ui.check"));
    // Built-in gate order preserved
    assert_eq!(step_ids[0], "builtin.secret-scan");
    assert_eq!(step_ids[1], "builtin.architecture-audit");
}

#[test]
fn rename_both_ends_deletion_and_control_or_lock_changes_expand_safely() {
    // 1. Staged rename from ui/app.ts -> api/moved.ts; caller passes ONLY new name!
    let dir = fixture("fail");
    git(dir.path(), &["mv", "ui/app.ts", "api/moved.ts"]);
    let out = gate(
        dir.path(),
        &["diagnose", "--file", "api/moved.ts", "--json"],
    );
    assert!(out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "expanded");
    assert_eq!(val["evaluated_files"], json!(["api/moved.ts", "ui/app.ts"]));
    assert_eq!(val["affected_components"], json!(["api", "ui"]));
    assert!(val["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "RENAME_PAIR_EXPANDED"));

    // 2. Unstaged mv from ui/app.ts -> api/unstaged.ts; caller passes ONLY new name!
    let dir = fixture("fail");
    fs::rename(
        dir.path().join("ui/app.ts"),
        dir.path().join("api/unstaged.ts"),
    )
    .unwrap();
    let out = gate(
        dir.path(),
        &["diagnose", "--file", "api/unstaged.ts", "--json"],
    );
    assert!(out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "expanded");
    assert!(val["affected_components"]
        .as_array()
        .unwrap()
        .contains(&json!("ui")));
    assert!(val["affected_components"]
        .as_array()
        .unwrap()
        .contains(&json!("api")));

    // 3. Deleted tracked file -> retains historical impact
    let dir = fixture("fail");
    fs::remove_file(dir.path().join("core/lib.rs")).unwrap();
    let out = gate(dir.path(), &["diagnose", "--file", "core/lib.rs", "--json"]);
    assert!(out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "expanded");
    assert_eq!(val["affected_components"], json!(["api", "core"]));

    // 4. Dependency lockfile modified in worktree while caller passes single ui file -> expands to ALL!
    let dir = fixture("all");
    fs::write(dir.path().join("Cargo.lock"), "# lock changed\n").unwrap();
    let out = gate(dir.path(), &["diagnose", "--file", "ui/app.ts", "--json"]);
    assert!(out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "expanded");
    assert_eq!(
        val["affected_components"],
        json!(["api", "core", "support", "ui"])
    );
    assert!(val["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "CONTROL_OR_LOCK_CHANGED"));
}

#[test]
fn stale_impact_pin_unmatched_policies_invalid_paths_and_non_git_fail_closed() {
    // 1. Stale impact pin blocks narrowing (undecidable, exit 1, does NOT claim --all fixes bad pin)
    let dir = fixture("fail");
    fs::write(dir.path().join("graph.pin"), "stale-mutation\n").unwrap();
    let out = gate(dir.path(), &["diagnose", "--file", "ui/app.ts", "--json"]);
    assert!(!out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "undecidable");
    assert_eq!(val["reasons"][0]["code"], "IMPACT_INPUT_PIN_STALE");
    assert_eq!(
        val["recommended_commands"],
        json!([["harness-gate", "config", "check"]])
    );

    // 2. Unmatched policies: fail, all, ignore
    for (policy, expect_ok, expect_status) in [
        ("fail", false, "undecidable"),
        ("all", true, "expanded"),
        ("ignore", true, "bounded"),
    ] {
        let dir = fixture(policy);
        fs::write(dir.path().join("README.md"), "unmatched\n").unwrap();
        let out = gate(dir.path(), &["diagnose", "--file", "README.md", "--json"]);
        assert_eq!(out.status.success(), expect_ok, "policy={policy}");
        let val = parse_valid_diagnostic(&out);
        assert_eq!(val["status"], expect_status, "policy={policy}");
        if policy == "ignore" {
            assert!(val["omissions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["code"] == "UNMATCHED_IGNORED"));
        }
    }

    // 3. Invalid paths: traversal, absolute, symlink, directory, nonexistent untracked
    let dir = fixture("fail");
    std::os::unix::fs::symlink(dir.path().join("ui/app.ts"), dir.path().join("ui/link.ts"))
        .unwrap();
    for bad in [
        "../outside.rs",
        "/etc/passwd",
        "ui/link.ts",
        "ui",
        "never/existed.rs",
    ] {
        let out = gate(dir.path(), &["diagnose", "--file", bad, "--json"]);
        assert!(!out.status.success(), "expected failure for {bad}");
        let val = parse_valid_diagnostic(&out);
        assert_eq!(val["status"], "invalid_request", "bad={bad}");
    }

    // 4. Unknown profile -> invalid_request
    let out = gate(
        dir.path(),
        &[
            "diagnose",
            "--file",
            "ui/app.ts",
            "--profile",
            "nonexistent",
            "--json",
        ],
    );
    assert!(!out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "invalid_request");
    assert_eq!(val["reasons"][0]["code"], "UNKNOWN_PROFILE");

    // 5. Non-Git directory -> undecidable
    let nogit = TempDir::new().unwrap();
    assert!(gate(nogit.path(), &["init", "--preset", "generic"])
        .status
        .success());
    fs::write(nogit.path().join("file.txt"), "data\n").unwrap();
    let out = gate(nogit.path(), &["diagnose", "--file", "file.txt", "--json"]);
    assert!(!out.status.success());
    let val = parse_valid_diagnostic(&out);
    assert_eq!(val["status"], "undecidable");
    assert_eq!(val["reasons"][0]["code"], "GIT_CONTEXT_UNAVAILABLE");
    assert!(!nogit.path().join(".harness-gate/reports").exists());
}

#[test]
fn zero_pollution_of_reports_cache_baseline_nonce_and_hook_keeps_staged_snapshot_semantics() {
    let dir = fixture("fail");
    let scratch = TempDir::new().unwrap();
    let cache_dir = scratch.path().join("cache");
    let ledger_dir = scratch.path().join("ledger");
    fs::create_dir_all(dir.path().join(".harness-gate/reports")).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&ledger_dir).unwrap();

    let report_sentinel = dir.path().join(".harness-gate/reports/test_result.json");
    let cache_sentinel = cache_dir.join("entry.sentinel");
    let ledger_sentinel = ledger_dir.join("nonce.sentinel");
    let baseline_sentinel = dir.path().join(".harness-gate/baseline.sentinel");
    fs::write(&report_sentinel, "{\"sentinel\":\"formal-report\"}\n").unwrap();
    fs::write(&cache_sentinel, "cache-sentinel").unwrap();
    fs::write(&ledger_sentinel, "ledger-sentinel").unwrap();
    fs::write(&baseline_sentinel, "baseline-sentinel").unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(dir.path())
        .arg("--step-cache-dir")
        .arg(&cache_dir)
        .arg("--replay-state-dir")
        .arg(&ledger_dir)
        .args(["diagnose", "--file", "ui/app.ts", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let _ = parse_valid_diagnostic(&out);

    // Every formal sentinel is byte-for-byte untouched!
    assert_eq!(
        fs::read_to_string(&report_sentinel).unwrap(),
        "{\"sentinel\":\"formal-report\"}\n"
    );
    assert_eq!(
        fs::read_to_string(&cache_sentinel).unwrap(),
        "cache-sentinel"
    );
    assert_eq!(
        fs::read_to_string(&ledger_sentinel).unwrap(),
        "ledger-sentinel"
    );
    assert_eq!(
        fs::read_to_string(&baseline_sentinel).unwrap(),
        "baseline-sentinel"
    );

    // Prove original `hook` still executes strictly on `staged_snapshot`!
    // Stage a passing `check.sh` and core file change, then put a failing `check.sh` ONLY in working tree.
    fs::write(dir.path().join("core/lib.rs"), "pub fn staged_ok() {}\n").unwrap();
    fs::write(dir.path().join("check.sh"), "exit 0\n").unwrap();
    git(dir.path(), &["add", "core/lib.rs", "check.sh"]);
    // Contradictory working tree version that fails!
    fs::write(dir.path().join("check.sh"), "exit 42\n").unwrap();

    let hook_out = gate(dir.path(), &["hook", "--json"]);
    assert!(
        hook_out.status.success(),
        "hook must run staged snapshot (exit 0), not working tree (exit 42): stdout={} stderr={}",
        String::from_utf8_lossy(&hook_out.stdout),
        String::from_utf8_lossy(&hook_out.stderr)
    );
    let summary: Value = serde_json::from_slice(&hook_out.stdout).unwrap();
    assert_eq!(summary["input_mode"], "staged");
    assert_eq!(summary["passed"], true);
}

#[test]
fn staged_rewritten_rename_preserves_both_sides_in_either_direction_a1() {
    let dir = fixture("fail");
    // Delete ui/app.ts and stage a completely rewritten api/moved.ts so Git -M reports D + A (no R).
    fs::remove_file(dir.path().join("ui/app.ts")).unwrap();
    fs::write(
        dir.path().join("api/moved.ts"),
        "export const completelyDifferent = [10, 20, 30, 40, 50];\n",
    )
    .unwrap();
    git(dir.path(), &["add", "-A"]);
    let status = Command::new("git")
        .args(["diff", "--cached", "--name-status", "-M"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let status_text = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_text.contains("D\tui/app.ts") && status_text.contains("A\tapi/moved.ts"),
        "expected D+A without rename fold, got:\n{status_text}"
    );
    assert!(!status_text.contains("\nR") && !status_text.starts_with('R'));

    // Forward direction: caller passes ONLY new path api/moved.ts -> must include BOTH ui and api (+ steps)!
    let fwd = gate(
        dir.path(),
        &["diagnose", "--file", "api/moved.ts", "--json"],
    );
    assert!(fwd.status.success());
    let fwd_val = parse_valid_diagnostic(&fwd);
    assert_eq!(fwd_val["status"], "expanded");
    assert_eq!(fwd_val["affected_components"], json!(["api", "ui"]));
    let fwd_steps: Vec<&str> = fwd_val["selected_steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert!(
        fwd_steps.contains(&"ui.check"),
        "missing ui.check: {fwd_steps:?}"
    );
    assert!(
        fwd_steps.contains(&"api.check"),
        "missing api.check: {fwd_steps:?}"
    );
    assert!(fwd_steps.contains(&"support.setup"));

    // Reverse direction: caller passes ONLY deleted old path ui/app.ts -> must include BOTH ui and api (+ steps)!
    let rev = gate(dir.path(), &["diagnose", "--file", "ui/app.ts", "--json"]);
    assert!(rev.status.success());
    let rev_val = parse_valid_diagnostic(&rev);
    assert_eq!(rev_val["status"], "expanded");
    assert_eq!(rev_val["affected_components"], json!(["api", "ui"]));
    let rev_steps: Vec<&str> = rev_val["selected_steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();
    assert!(
        rev_steps.contains(&"ui.check"),
        "missing ui.check: {rev_steps:?}"
    );
    assert!(
        rev_steps.contains(&"api.check"),
        "missing api.check: {rev_steps:?}"
    );
    assert!(rev_steps.contains(&"support.setup"));
}

#[test]
fn custom_audit_and_secrets_rule_paths_expand_for_staged_and_unstaged_edits_b3() {
    for (rule_rel, stage_change) in [
        ("rules/audit.toml", false),
        ("rules/audit.toml", true),
        ("rules/secrets.toml", false),
        ("rules/secrets.toml", true),
    ] {
        let dir = fixture("all");
        fs::create_dir_all(dir.path().join("rules")).unwrap();
        fs::copy(
            dir.path().join(".harness-gate/audit.toml"),
            dir.path().join("rules/audit.toml"),
        )
        .unwrap();
        fs::copy(
            dir.path().join(".harness-gate/secrets.toml"),
            dir.path().join("rules/secrets.toml"),
        )
        .unwrap();
        let flow_path = dir.path().join(".harness-gate/flow.toml");
        let flow = fs::read_to_string(&flow_path)
            .unwrap()
            .replace(
                "audit_config = \".harness-gate/audit.toml\"",
                "audit_config = \"rules/audit.toml\"",
            )
            .replace(
                "secrets_config = \".harness-gate/secrets.toml\"",
                "secrets_config = \"rules/secrets.toml\"",
            );
        fs::write(&flow_path, flow).unwrap();
        git(dir.path(), &["add", "-A"]);
        git(dir.path(), &["commit", "--quiet", "-m", "custom rules"]);

        let target = dir.path().join(rule_rel);
        let original = fs::read_to_string(&target).unwrap();
        fs::write(&target, format!("{original}\n# rule tweak\n")).unwrap();
        if stage_change {
            git(dir.path(), &["add", rule_rel]);
        }

        let out = gate(dir.path(), &["diagnose", "--file", "ui/app.ts", "--json"]);
        assert!(out.status.success(), "{rule_rel} staged={stage_change}");
        let val = parse_valid_diagnostic(&out);
        assert_eq!(
            val["status"], "expanded",
            "{rule_rel} staged={stage_change}"
        );
        assert_eq!(
            val["affected_components"],
            json!(["api", "core", "support", "ui"]),
            "{rule_rel} staged={stage_change}"
        );
        assert!(
            val["reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["code"] == "CONTROL_OR_LOCK_CHANGED"),
            "{rule_rel} staged={stage_change}: {val}"
        );
    }
}
