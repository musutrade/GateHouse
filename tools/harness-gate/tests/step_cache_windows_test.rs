//! Windows / non-Unix fail-closed `step-cache/v1` CLI contract tests (#216).
//!
//! Verifies that non-Unix hosts preserve `BYPASS / CACHE_PLATFORM_UNSUPPORTED`
//! execution without creating cache directories and reject `cache-clear`
//! explicitly until an equivalent Windows trusted storage backend passes its
//! acceptance gates.
#![cfg(not(unix))]

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn cli(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(root)
        .args(args)
        .output()
        .unwrap()
}

fn successful(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    successful(output);
}

#[test]
fn non_unix_step_cache_fails_closed_to_platform_unsupported_bypass_and_rejects_clear() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let project = root.join("project");
    fs::create_dir(&project).unwrap();
    let cache = root.join("host-cache");
    let cache_name = cache.to_str().unwrap();

    successful(cli(&project, &["init", "--preset", "generic"]));

    // Pin cmd.exe on Windows (or current executable fallback) as the absolute toolchain entry.
    let program_path = std::env::var_os("ComSpec")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::current_exe().unwrap());
    let program_name = program_path
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let flow = format!(
        r#"
version = 2
[project]
name = "win-cache-cli"
default_profile = "full"
hook_profile = "full"
[paths]
reports = ".harness-gate/reports"
audit_config = ".harness-gate/audit.toml"
secrets_config = ".harness-gate/secrets.toml"
[policy]
required_steps = ["project.check"]
[scope]
unmatched = "all"
[[scope.rules]]
patterns = ["**"]
components = ["project"]
[[steps]]
id = "project.check"
label = "win cache check"
component = "project"
profiles = ["full"]
program = {program_name:?}
args = ["/C", "echo", "win-cache-ok"]
cwd = "{{root}}"
log = "check.log"
timeout_secs = 60
[steps.cache]
version = 1
deterministic = true
side_effect_free = true
inputs = []
outputs = []
toolchain = [{program_path:?}]
environment = []
"#,
        program_name = program_name,
        program_path = program_path.to_str().unwrap()
    );
    fs::write(project.join(".harness-gate/flow.toml"), &flow).unwrap();
    fs::write(project.join(".gitignore"), ".harness-gate/reports/\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.name", "fixture"],
        &["config", "user.email", "fixture@example.invalid"],
        &["config", "maintenance.auto", "false"],
        &["config", "gc.auto", "0"],
        &["add", "."],
        &["commit", "-qm", "fixture"],
    ] {
        git(&project, args);
    }

    successful(cli(
        &project,
        &["--step-cache-dir", cache_name, "verify", "--all"],
    ));
    let report: Value = serde_json::from_slice(
        &fs::read(project.join(".harness-gate/reports/test_result.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report["passed"], true);
    let step_cache = &report["steps"][2]["cache"];
    assert_eq!(step_cache["schema_version"], "step-cache/v1");
    assert_eq!(step_cache["status"], "BYPASS");
    assert_eq!(step_cache["reason"], "CACHE_PLATFORM_UNSUPPORTED");
    assert_eq!(step_cache["key"], Value::Null);
    assert_eq!(step_cache["source_invocation"], Value::Null);
    assert!(
        !cache.exists(),
        "unsupported platform must never create host cache directory"
    );

    let clear_out = cli(
        &project,
        &["--step-cache-dir", cache_name, "cache-clear", "--json"],
    );
    assert!(!clear_out.status.success(), "{clear_out:?}");
    assert!(clear_out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&clear_out.stderr).contains("Unix hosts only"),
        "{}",
        String::from_utf8_lossy(&clear_out.stderr)
    );
    assert!(!cache.exists());
}
