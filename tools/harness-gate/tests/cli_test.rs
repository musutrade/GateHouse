mod common;

use common::*;
use std::process::Command;

#[test]
fn test_help_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--help")
        .output()
        .expect("Failed to execute command");

    assert_success(&output);
    let stdout = stdout_str(&output);
    assert!(stdout.contains("harness-gate"));
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("Daily Verification:"));
    assert!(stdout.contains("Configuration & Diagnostics:"));
    assert!(stdout.contains("Reports & Findings:"));
    assert!(stdout.contains("Advanced & Operations:"));
    assert!(stdout.contains("Scan file contents for high-confidence credential patterns"));
    assert!(!stdout.contains("Scan file names for high-confidence credential patterns"));

    let short_help = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("-h")
        .output()
        .expect("Failed to execute -h");
    assert_success(&short_help);
    assert_eq!(stdout_str(&short_help), stdout);

    let subcommand_help = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("help")
        .output()
        .expect("Failed to execute help");
    assert_success(&subcommand_help);
    assert_eq!(stdout_str(&subcommand_help), stdout);

    let no_args = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .output()
        .expect("Failed to execute without args");
    assert_eq!(no_args.status.code(), Some(2));
    assert_eq!(stderr_str(&no_args), stdout);

    let secrets_help = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .args(["secrets", "--help"])
        .output()
        .expect("Failed to execute secrets --help");
    assert_success(&secrets_help);
    let secrets_stdout = stdout_str(&secrets_help);
    assert!(secrets_stdout.contains("Scan file contents for high-confidence credential patterns"));
    assert!(secrets_stdout.contains("without printing matched values"));
    assert!(secrets_stdout.contains("ACMR"));

    assert!(stdout.contains("Step 1 - Execution-only quick start"));
    assert!(stdout.contains("Step 2 - Trusted quality gates"));
    assert!(stdout.contains("--execution-only"));

    let init_help = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .args(["init", "--help"])
        .output()
        .expect("Failed to execute init --help");
    assert_success(&init_help);
    let init_stdout = stdout_str(&init_help);
    assert!(init_stdout.contains("--execution-only"));
    assert!(init_stdout.contains("quality.toml"));
}

#[test]
fn test_version_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--version")
        .output()
        .expect("Failed to execute command");

    assert_success(&output);
    let stdout = stdout_str(&output);
    assert!(stdout.contains("harness-gate"));
    assert_eq!(
        stdout.trim(),
        concat!("harness-gate ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn test_invalid_subcommand() {
    let output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("invalid-subcommand")
        .output()
        .expect("Failed to execute command");

    assert_failure(&output);
    let stderr = stderr_str(&output);
    assert!(stderr.contains("unrecognized subcommand") || stderr.contains("unexpected argument"));
}

#[test]
fn test_presets_command() {
    let output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("presets")
        .output()
        .expect("Failed to execute command");

    assert_success(&output);
    let stdout = stdout_str(&output);

    // Should list available presets
    assert!(stdout.contains("generic"));
}

#[test]
fn test_schema_export_writes_the_flow_schema_without_a_project_config() {
    let ctx = TestContext::new();
    let output = ctx.run_harness_gate(&["schema", "export"]);

    assert_success(&output);
    let schema = ctx.read_file("schema/flow.schema.json");
    assert!(schema.contains("\"title\": \"FlowConfig\""));
}

#[test]
fn test_init_with_invalid_preset() {
    let ctx = TestContext::new();
    let output = ctx.run_harness_gate(&["init", "--preset", "nonexistent-preset"]);

    assert_failure(&output);
    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("preset") || stderr.contains("not found") || stderr.contains("unknown")
    );
}

#[test]
fn test_verify_without_project() {
    let ctx = TestContext::new();
    let output = ctx.run_harness_gate(&["verify", "--all"]);

    assert_failure(&output);
    let stderr = stderr_str(&output);
    // Should error about missing config or not being in a project
    assert!(
        stderr.contains("not found")
            || stderr.contains("No such file")
            || stderr.contains("config")
    );
}

#[test]
fn test_config_check_without_config() {
    let ctx = TestContext::new();
    let output = ctx.run_harness_gate(&["config", "check"]);

    // Should fail when no config exists
    assert_failure(&output);
    let stderr = stderr_str(&output);
    assert!(stderr.contains("harness-gate init --preset generic"));
    assert!(stderr.contains("version = 2"));
}

#[test]
fn test_legacy_report_dir_alias_warns_and_new_namespace_wins() {
    let ctx = TestContext::new();
    ctx.init_preset("generic");

    let legacy = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .args(["--color", "never", "config", "print", "--resolved"])
        .arg("--project-root")
        .arg(&ctx.project_root)
        .env("REPORT_DIR", ".harness-gate/legacy-reports")
        .env_remove("HARNESS_GATE_REPORTS")
        .output()
        .expect("run config print with legacy report alias");
    assert_success(&legacy);
    assert!(stdout_str(&legacy).contains(".harness-gate/legacy-reports"));
    assert!(stderr_str(&legacy).contains("REPORT_DIR is deprecated"));

    let current = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .args(["--color", "never", "config", "print", "--resolved"])
        .arg("--project-root")
        .arg(&ctx.project_root)
        .env("REPORT_DIR", ".harness-gate/legacy-reports")
        .env("HARNESS_GATE_REPORTS", ".harness-gate/current-reports")
        .output()
        .expect("run config print with both report aliases");
    assert_success(&current);
    assert!(stdout_str(&current).contains(".harness-gate/current-reports"));
}

#[test]
fn test_scope_without_git() {
    let ctx = TestContext::new();
    assert_success(&ctx.run_harness_gate(&["init", "--preset", "generic"]));
    let output = ctx.run_harness_gate(&["scope"]);

    assert_failure(&output);
    assert!(stderr_str(&output).contains("ERROR [E1301]"));
}

#[test]
fn test_audit_reports_a_typed_configuration_error() {
    let ctx = TestContext::new();
    assert_success(&ctx.run_harness_gate(&["init", "--preset", "generic"]));
    ctx.write_file(
        ".harness-gate/audit.toml",
        "version = 999\n[engine]\nignore_filename = \".gitignore\"\n",
    );

    let output = ctx.run_harness_gate(&["audit"]);

    assert_failure(&output);
    assert!(stderr_str(&output).contains("ERROR [E1101]"));
}

#[test]
fn test_rust_and_python_projects_use_their_own_audit_configuration() {
    let rust = TestContext::new();
    let python = TestContext::new();
    rust.init_preset("generic");
    python.init_preset("generic");

    rust.write_file("src/lib.rs", "pub fn ready() {}\n");
    python.write_file("app/main.py", "def ready():\n    return True\n");
    let rust_flow = rust
        .read_file(".harness-gate/flow.toml")
        .replace(".harness-gate/audit.toml", "policies/rust-audit.toml");
    rust.write_file(".harness-gate/flow.toml", &rust_flow);
    let python_flow = python
        .read_file(".harness-gate/flow.toml")
        .replace(".harness-gate/audit.toml", "policies/python-audit.toml");
    python.write_file(".harness-gate/flow.toml", &python_flow);

    let rust_audit = rust
        .read_file(".harness-gate/audit.toml")
        .replace("review_context.json", "rust-review-context.json")
        + r#"

[[hard_rules]]
name = "Rust unsafe policy"
severity = "blocker"
paths = ["src"]
extensions = ["rs"]
patterns = ["unsafe\\s*\\{"]
"#;
    rust.write_file("policies/rust-audit.toml", &rust_audit);
    let python_audit = python
        .read_file(".harness-gate/audit.toml")
        .replace("review_context.json", "python-review-context.json")
        + r#"

[engine.comment_syntax.py]
line = ['#']
strings = [
  { start = "'", end = "'", escape = "\\" },
  { start = "\"", end = "\"", escape = "\\" },
]

[[hard_rules]]
name = "Python eval policy"
severity = "blocker"
paths = ["app"]
extensions = ["py"]
patterns = ["eval\\s*\\("]
"#;
    python.write_file("policies/python-audit.toml", &python_audit);

    let rust_output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .args(["--color", "never", "audit"])
        .current_dir(&rust.project_root)
        .env("PROJECT_ROOT", &python.project_root)
        .env(
            "HARNESS_GATE_CONFIG",
            python.project_root.join(".harness-gate/flow.toml"),
        )
        .env(
            "AUDITOR_CONFIG",
            python.project_root.join("policies/python-audit.toml"),
        )
        .env(
            "HARNESS_GATE_AUDIT_CONFIG",
            python.project_root.join("policies/python-audit.toml"),
        )
        .output()
        .expect("run audit for the Rust project");
    assert_success(&rust_output);
    assert!(
        stdout_str(&rust_output).contains("rust-review-context.json"),
        "{}",
        stdout_str(&rust_output)
    );
    assert!(rust.file_exists(".harness-gate/reports/rust-review-context.json"));
    assert!(!python.file_exists(".harness-gate/reports/rust-review-context.json"));

    let python_output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .args(["--color", "never", "audit"])
        .current_dir(&python.project_root)
        .env("PROJECT_ROOT", &rust.project_root)
        .env(
            "HARNESS_GATE_CONFIG",
            rust.project_root.join(".harness-gate/flow.toml"),
        )
        .env(
            "AUDITOR_CONFIG",
            rust.project_root.join("policies/rust-audit.toml"),
        )
        .env(
            "HARNESS_GATE_AUDIT_CONFIG",
            rust.project_root.join("policies/rust-audit.toml"),
        )
        .output()
        .expect("run audit for the Python project");
    assert_success(&python_output);
    assert!(
        stdout_str(&python_output).contains("python-review-context.json"),
        "{}",
        stdout_str(&python_output)
    );
    assert!(python.file_exists(".harness-gate/reports/python-review-context.json"));
    assert!(!rust.file_exists(".harness-gate/reports/python-review-context.json"));
}

#[test]
fn test_secrets_reports_a_typed_configuration_error() {
    let ctx = TestContext::new();
    assert_success(&ctx.run_harness_gate(&["init", "--preset", "generic"]));
    ctx.init_git();
    ctx.write_file(
        ".harness-gate/secrets.toml",
        "version = 2\nrules = []\n[placeholders]\nminimum_unique_characters = 4\nmaximum_nonalphanumeric_characters = 2\nprefixes = []\nmarkers = []\nexact = []\n",
    );

    let output = ctx.run_harness_gate(&["secrets"]);

    assert_failure(&output);
    assert!(stderr_str(&output).contains("ERROR [E1201]"));
}

#[test]
fn test_verify_reports_a_typed_selection_error() {
    let ctx = TestContext::new();
    assert_success(&ctx.run_harness_gate(&["init", "--preset", "generic"]));

    let output = ctx.run_harness_gate(&["verify", "--all", "--profile", "missing"]);

    assert_failure(&output);
    assert!(stderr_str(&output).contains("ERROR [E1401]"));
}

#[test]
fn test_doctor_basic() {
    let ctx = TestContext::new();

    // Create minimal config to avoid error
    ctx.write_file(
        ".harness-gate/flow.toml",
        r#"
version = 2
[scope]
default = []
"#,
    );

    let output = ctx.run_harness_gate(&["doctor"]);

    // Doctor should run (might report issues but shouldn't crash)
    // We don't assert success because it depends on system state
    let stderr = stderr_str(&output);
    assert!(!stderr.contains("panic") && !stderr.contains("thread panicked"));
}

#[test]
fn test_cleanup_dry_run_writes_machine_readable_evidence() {
    let ctx = TestContext::new();
    assert_success(&ctx.run_harness_gate(&["init", "--preset", "generic"]));

    let output = ctx.run_harness_gate(&["cleanup", "--dry-run", "--json"]);
    assert_success(&output);
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cleanup JSON output");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["owner_marker"], "harness-gate");
    assert_eq!(report["dry_run"], true);
    assert!(ctx.file_exists(".harness-gate/reports/cleanup.json"));
}

#[cfg(target_os = "linux")]
#[test]
fn test_cleanup_retains_legacy_podman_lease_with_migration_diagnostic() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    let ctx = TestContext::new();
    assert_success(&ctx.run_harness_gate(&["init", "--preset", "generic"]));
    let root = ctx.project_root.canonicalize().unwrap();
    let identity = root.to_string_lossy().into_owned();
    let resource = "service:legacy-fixture";
    let invocation = "1".repeat(32);
    let marker_rel = format!(".harness-gate/reports/leases/{}.json", {
        let mut digest = Sha256::new();
        digest.update(resource.as_bytes());
        let hex = format!("{:x}", digest.finalize());
        hex[..16].to_string()
    });
    let labels = serde_json::json!({
        "harness-gate.owner": "harness-gate",
        "harness-gate.schema": "2",
        "harness-gate.project": identity,
        "harness-gate.resource": resource,
        "harness-gate.kind": "container",
        "harness-gate.invocation": invocation,
    });
    let marker = serde_json::json!({
        "owner_marker": "harness-gate",
        "schema_version": 2,
        "project_identity": identity,
        "resource_id": resource,
        "resource_kind": "container",
        "invocation_id": invocation,
        "pid": 0,
        "process_start_identity": "linux:1",
        "created_at": 0,
        "heartbeat_at": 0,
        "expires_at": 0,
        "resource_name": "harness-gate-legacy-fixture",
        "runtime": "podman",
        "runtime_labels": labels,
        "runtime_object_id": "a".repeat(64),
    });
    ctx.write_file(&marker_rel, &serde_json::to_string_pretty(&marker).unwrap());
    let original = ctx.read_file(&marker_rel);

    let trap = root.join(".engine-trap");
    std::fs::create_dir(&trap).unwrap();
    let trap_log = root.join("engine-was-called");
    for engine in ["podman", "docker"] {
        let path = trap.join(engine);
        std::fs::write(&path, "#!/bin/sh\ntouch \"$HG_ENGINE_TRAP\"\nexit 97\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = format!(
        "{}:{}",
        trap.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .env(
                "HARNESS_GATE_PRESETS_DIR",
                Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/preset-compat"),
            )
            .env("PATH", &path)
            .env("HG_ENGINE_TRAP", &trap_log)
            .args(args)
            .arg("--project-root")
            .arg(&ctx.project_root)
            .output()
            .unwrap()
    };

    let dry_run = run(&["cleanup", "--dry-run"]);
    assert_failure(&dry_run);
    let stdout = stdout_str(&dry_run);
    assert!(stdout.contains("Cleanup (dry-run):"), "{stdout}");
    assert!(stdout.contains("retained"), "{stdout}");
    assert!(stdout.contains(resource), "{stdout}");
    assert!(
        stderr_str(&dry_run).contains("cleanup failure:"),
        "{}",
        stderr_str(&dry_run)
    );
    assert_eq!(ctx.read_file(&marker_rel), original);
    assert!(!trap_log.exists(), "dry-run must not execute an engine");

    let apply = run(&["cleanup"]);
    assert_failure(&apply);
    let stdout = stdout_str(&apply);
    assert!(stdout.contains("Cleanup complete:"), "{stdout}");
    assert!(stdout.contains("failed"), "{stdout}");
    assert!(stdout.contains(resource), "{stdout}");
    assert_eq!(ctx.read_file(&marker_rel), original);
    assert!(!trap_log.exists(), "apply must not execute an engine");

    let json = run(&["cleanup", "--dry-run", "--json"]);
    assert_failure(&json);
    let report: serde_json::Value =
        serde_json::from_slice(&json.stdout).expect("cleanup JSON output");
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["resources"][0]["action"], "retained");
    assert_eq!(report["resources"][0]["resource_id"], resource);
    assert!(report["failures"]
        .as_array()
        .is_some_and(|failures| !failures.is_empty()));
    assert_eq!(ctx.read_file(&marker_rel), original);
    assert!(
        !trap_log.exists(),
        "JSON dry-run must not execute an engine"
    );
}

#[test]
fn test_color_always_styles_human_readable_output() {
    let ctx = TestContext::new();
    ctx.write_file(
        ".harness-gate/flow.toml",
        "version = 2\n[scope]\ndefault = []\n",
    );

    let output = ctx.run_harness_gate(&["--color", "always", "doctor"]);

    assert!(stdout_str(&output).contains("\x1b[") || stderr_str(&output).contains("\x1b["));
}

#[test]
fn test_color_never_keeps_human_readable_output_plain() {
    let ctx = TestContext::new();
    ctx.write_file(
        ".harness-gate/flow.toml",
        "version = 2\n[scope]\ndefault = []\n",
    );

    let output = ctx.run_harness_gate(&["--color", "never", "doctor"]);

    assert!(!stdout_str(&output).contains("\x1b["));
    assert!(!stderr_str(&output).contains("\x1b["));
}

#[test]
fn quality_config_commands_cross_validate_both_planes() {
    let ctx = TestContext::new();
    // Start flow-only; the reference ecosystem presets now explicitly enable quality.
    ctx.init_preset("generic");
    ctx.write_file(
        ".harness-gate/flow.toml",
        include_str!("../fixtures/preset-compat/rust-api.flow.toml"),
    );
    let legacy = ctx.run_harness_gate(&["config", "print", "--resolved"]);
    assert_success(&legacy);
    let raw_flow = ctx.run_harness_gate(&["config", "print"]);
    assert_success(&raw_flow);
    assert_eq!(
        stdout_str(&raw_flow),
        include_str!("../fixtures/preset-compat/rust-api.flow.toml")
    );
    assert_failure(&ctx.run_harness_gate(&["config", "print", "--quality"]));
    let quality = include_str!("../fixtures/workflow/quality.toml");
    ctx.write_file(".harness-gate/quality.toml", quality);
    ctx.write_file(
        ".harness-gate/policy.json",
        include_str!("../fixtures/workflow/policy.json"),
    );
    assert_success(&ctx.run_harness_gate(&["config", "check"]));
    assert_success(&ctx.run_harness_gate(&["config", "check", "--format", "json"]));
    let printed = ctx.run_harness_gate(&["config", "print", "--quality"]);
    assert_success(&printed);
    assert_eq!(stdout_str(&printed).trim(), quality.trim());
    assert_success(&ctx.run_harness_gate(&["config", "print", "--quality", "--resolved"]));
    assert_eq!(
        stdout_str(&legacy),
        stdout_str(&ctx.run_harness_gate(&["config", "print", "--resolved"]))
    );
    let raw_flow_with_quality = ctx.run_harness_gate(&["config", "print"]);
    assert_success(&raw_flow_with_quality);
    assert_eq!(stdout_str(&raw_flow), stdout_str(&raw_flow_with_quality));
    for invalid in [
        quality.replace(
            "flow_components = [\"app\"]",
            "flow_components = [\"missing\"]",
        ),
        quality.replace(
            "[collectors.coverage]",
            "[collectors.coverage]\nrequired = true",
        ),
    ] {
        ctx.write_file(".harness-gate/quality.toml", &invalid);
        assert_failure(&ctx.run_harness_gate(&["config", "check"]));
        assert_failure(&ctx.run_harness_gate(&["config", "print"]));
        let output = ctx.run_harness_gate(&["config", "check", "--format", "json"]);
        assert_failure(&output);
        let report: serde_json::Value = serde_json::from_str(&stdout_str(&output)).unwrap();
        assert!(report.to_string().contains("HGCFG-QUALITY"));
    }
}

#[test]
fn quality_schema_exports_without_project_or_enabling_quality() {
    let ctx = TestContext::new();
    assert_success(&ctx.run_harness_gate(&["schema", "export", "--quality"]));
    let schema: serde_json::Value =
        serde_json::from_str(&ctx.read_file("schema/quality.schema.json")).unwrap();
    assert_eq!(schema["title"], "QualityConfig");
    assert_success(&ctx.run_harness_gate(&[
        "schema",
        "export",
        "--quality",
        "--output",
        "custom.json",
    ]));
    assert_eq!(
        ctx.read_file("custom.json"),
        ctx.read_file("schema/quality.schema.json")
    );
    assert_failure(&ctx.run_harness_gate(&[
        "schema",
        "export",
        "--quality",
        "--output",
        "../escape.json",
    ]));
    ctx.init_preset("generic");
    assert_success(&ctx.run_harness_gate(&["config", "check"]));
    assert_failure(&ctx.run_harness_gate(&["config", "print", "--quality"]));
}

#[test]
fn external_catalog_cli_precedence_and_missing_directory_fail_closed() {
    let catalog = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/preset-compat");
    let binary = env!("CARGO_BIN_EXE_harness-gate");
    let builtin = Command::new(binary)
        .arg("presets")
        .env_remove("HARNESS_GATE_PRESETS_DIR")
        .output()
        .unwrap();
    assert_success(&builtin);
    assert!(!stdout_str(&builtin).contains("rust-api"));
    let external = Command::new(binary)
        .arg("presets")
        .env("HARNESS_GATE_PRESETS_DIR", &catalog)
        .output()
        .unwrap();
    assert_success(&external);
    assert!(stdout_str(&external).contains("rust-api"));
    let missing = catalog.join("missing");
    let explicit = Command::new(binary)
        .args(["presets", "--presets-dir"])
        .arg(&catalog)
        .env("HARNESS_GATE_PRESETS_DIR", &missing)
        .output()
        .unwrap();
    assert_success(&explicit);
    let invalid = Command::new(binary)
        .args(["presets", "--presets-dir"])
        .arg(&missing)
        .env("HARNESS_GATE_PRESETS_DIR", &catalog)
        .output()
        .unwrap();
    assert_failure(&invalid);
    let ctx = TestContext::new();
    let no_catalog = Command::new(binary)
        .arg("--project-root")
        .arg(&ctx.project_root)
        .args(["init", "--preset", "rust-api"])
        .env_remove("HARNESS_GATE_PRESETS_DIR")
        .output()
        .unwrap();
    assert_failure(&no_catalog);
    assert!(!ctx.project_root.join(".harness-gate/flow.toml").exists());
}

#[test]
fn grouped_report_and_cache_commands_match_top_level_counterparts_without_project() {
    use sha2::{Digest, Sha256};
    use std::fs;

    let binary = env!("CARGO_BIN_EXE_harness-gate");
    let workspace = tempfile::tempdir().unwrap();
    let project = workspace.path().join("project");
    fs::create_dir(&project).unwrap();

    assert_success(
        &Command::new(binary)
            .arg("--project-root")
            .arg(&project)
            .args(["init", "--preset", "generic"])
            .output()
            .unwrap(),
    );
    fs::create_dir(project.join("templates")).unwrap();
    fs::write(
        project.join("templates/verification.html"),
        include_str!("../templates/verification.html"),
    )
    .unwrap();
    let flow = fs::read_to_string(project.join(".harness-gate/flow.toml")).unwrap();
    let updated_flow = if flow.contains("[report_templates]") {
        flow.replacen(
            "[report_templates]",
            "[report_templates]\nroot = \"templates\"\ntemplate = \"templates/verification.html\"",
            1,
        )
    } else {
        format!(
            "{flow}\n[report_templates]\nroot = \"templates\"\ntemplate = \"templates/verification.html\"\n"
        )
    };
    fs::write(project.join(".harness-gate/flow.toml"), updated_flow).unwrap();
    fs::write(project.join(".gitignore"), ".harness-gate/reports/\n").unwrap();

    for git_args in [
        &["init", "-q"][..],
        &["config", "user.name", "Parity Test"],
        &["config", "user.email", "parity@example.invalid"],
        &["add", "."],
        &["commit", "-qm", "fixture"],
    ] {
        assert_success(
            &Command::new("git")
                .current_dir(&project)
                .args(git_args)
                .output()
                .unwrap(),
        );
    }
    let commit = stdout_str(
        &Command::new("git")
            .current_dir(&project)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap(),
    )
    .trim()
    .to_string();

    assert_success(
        &Command::new(binary)
            .arg("--project-root")
            .arg(&project)
            .args(["verify", "--all"])
            .output()
            .unwrap(),
    );

    let reports_dir = project.join(".harness-gate/reports");
    let machine_bytes = fs::read(reports_dir.join("test_result.json")).unwrap();
    let machine: serde_json::Value = serde_json::from_slice(&machine_bytes).unwrap();
    let invocation_dir = std::path::PathBuf::from(machine["report_directory"].as_str().unwrap());

    // Copy saved evidence into an isolated project-less archive directory and delete the project.
    let archive = workspace.path().join("archive");
    let saved = archive.join("saved");
    fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let target = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    copy_dir(&invocation_dir, &saved);
    let pin = |name: &str| format!("{:x}", Sha256::digest(fs::read(saved.join(name)).unwrap()));
    let index = archive.join("index.json");
    fs::write(
        &index,
        serde_json::to_vec(&serde_json::json!({
            "schema": "harness-report-history/v1",
            "samples": [{
                "directory": "saved",
                "machine_sha256": pin("test_result.json"),
                "manifest_sha256": pin("manifest.json"),
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::remove_dir_all(&project).unwrap();
    assert!(!project.exists());

    // Run from a clean empty directory with a non-existent --project-root to verify
    // project-less execution boundary parity for every grouped and top-level command.
    let empty_cwd = workspace.path().join("empty");
    fs::create_dir(&empty_cwd).unwrap();
    let run_projectless = |args: &[&str]| {
        Command::new(binary)
            .current_dir(&empty_cwd)
            .args(["--color", "never", "--project-root"])
            .arg(&project)
            .args(args)
            .output()
            .unwrap()
    };
    let normalize_output = |text: &str, dir: &std::path::Path| {
        let mut normalized = text.to_string();
        for candidate in [fs::canonicalize(dir).ok(), Some(dir.to_path_buf())]
            .into_iter()
            .flatten()
        {
            let raw = candidate.display().to_string();
            let escaped = raw.escape_debug().to_string();
            normalized = normalized.replace(&escaped, "<OUT>").replace(&raw, "<OUT>");
        }
        normalized
    };
    let index_str = index.to_str().unwrap();

    // 1. report verify vs report-verify
    let flat_verify = run_projectless(&["report-verify", "--input", index_str]);
    let grouped_verify = run_projectless(&["report", "verify", "--input", index_str]);
    assert_success(&flat_verify);
    assert_success(&grouped_verify);
    assert_eq!(flat_verify.stdout, grouped_verify.stdout);
    assert_eq!(flat_verify.stderr, grouped_verify.stderr);

    // 2. report history vs report-history
    let hist_flat_dir = workspace.path().join("hist-flat");
    let hist_grouped_dir = workspace.path().join("hist-grouped");
    let flat_hist = run_projectless(&[
        "report-history",
        "--input",
        index_str,
        "--output",
        hist_flat_dir.to_str().unwrap(),
        "--policy",
        "absent",
        "--subject",
        "absent",
        "--metric",
        "coverage.line",
    ]);
    let grouped_hist = run_projectless(&[
        "report",
        "history",
        "--input",
        index_str,
        "--output",
        hist_grouped_dir.to_str().unwrap(),
        "--policy",
        "absent",
        "--subject",
        "absent",
        "--metric",
        "coverage.line",
    ]);
    assert_success(&flat_hist);
    assert_success(&grouped_hist);
    assert_eq!(
        normalize_output(&stdout_str(&flat_hist), &hist_flat_dir),
        normalize_output(&stdout_str(&grouped_hist), &hist_grouped_dir)
    );
    assert_eq!(
        fs::read(hist_flat_dir.join("history.html")).unwrap(),
        fs::read(hist_grouped_dir.join("history.html")).unwrap()
    );
    assert_eq!(
        fs::read(hist_flat_dir.join("provenance.json")).unwrap(),
        fs::read(hist_grouped_dir.join("provenance.json")).unwrap()
    );

    // 3. report dashboard vs report-dashboard (flow-only archive rejects missing quality series identically)
    let dash_flat_dir = workspace.path().join("dash-flat");
    let dash_grouped_dir = workspace.path().join("dash-grouped");
    let flat_dash = run_projectless(&[
        "report-dashboard",
        "--input",
        index_str,
        "--output",
        dash_flat_dir.to_str().unwrap(),
        "--last-commits",
        "5",
    ]);
    let grouped_dash = run_projectless(&[
        "report",
        "dashboard",
        "--input",
        index_str,
        "--output",
        dash_grouped_dir.to_str().unwrap(),
        "--last-commits",
        "5",
    ]);
    assert_failure(&flat_dash);
    assert_eq!(flat_dash.status.code(), grouped_dash.status.code());
    assert_eq!(flat_dash.stdout, grouped_dash.stdout);
    assert_eq!(flat_dash.stderr, grouped_dash.stderr);
    assert!(!dash_flat_dir.exists());
    assert!(!dash_grouped_dir.exists());

    // 4. report export vs report-export (success + commit mismatch failure parity)
    let exp_flat_dir = workspace.path().join("exp-flat");
    let exp_grouped_dir = workspace.path().join("exp-grouped");
    let flat_exp = run_projectless(&[
        "report-export",
        "--input",
        index_str,
        "--output",
        exp_flat_dir.to_str().unwrap(),
        "--commit",
        &commit,
    ]);
    let grouped_exp = run_projectless(&[
        "report",
        "export",
        "--input",
        index_str,
        "--output",
        exp_grouped_dir.to_str().unwrap(),
        "--commit",
        &commit,
    ]);
    assert_success(&flat_exp);
    assert_success(&grouped_exp);
    assert_eq!(
        normalize_output(&stdout_str(&flat_exp), &exp_flat_dir),
        normalize_output(&stdout_str(&grouped_exp), &exp_grouped_dir)
    );
    assert_eq!(
        fs::read(exp_flat_dir.join("test_result.html")).unwrap(),
        fs::read(exp_grouped_dir.join("test_result.html")).unwrap()
    );
    assert_eq!(
        fs::read(exp_flat_dir.join("provenance.json")).unwrap(),
        fs::read(exp_grouped_dir.join("provenance.json")).unwrap()
    );

    let wrong_commit = "0".repeat(40);
    let exp_flat_fail = run_projectless(&[
        "report-export",
        "--input",
        index_str,
        "--output",
        workspace.path().join("exp-flat-fail").to_str().unwrap(),
        "--commit",
        &wrong_commit,
    ]);
    let exp_grouped_fail = run_projectless(&[
        "report",
        "export",
        "--input",
        index_str,
        "--output",
        workspace.path().join("exp-grouped-fail").to_str().unwrap(),
        "--commit",
        &wrong_commit,
    ]);
    assert_failure(&exp_flat_fail);
    assert_eq!(exp_flat_fail.status.code(), exp_grouped_fail.status.code());
    assert_eq!(exp_flat_fail.stderr, exp_grouped_fail.stderr);

    // 5. cache clear vs cache-clear missing --step-cache-dir error parity (project-less)
    let cache_flat_fail = run_projectless(&["cache-clear", "--json"]);
    let cache_grouped_fail = run_projectless(&["cache", "clear", "--json"]);
    assert_failure(&cache_flat_fail);
    assert_eq!(
        cache_flat_fail.status.code(),
        cache_grouped_fail.status.code()
    );
    assert_eq!(cache_flat_fail.stdout, cache_grouped_fail.stdout);
    assert_eq!(cache_flat_fail.stderr, cache_grouped_fail.stderr);

    // 6. Tampered saved report fails closed identically via report verify and report-verify
    fs::write(saved.join("logs/git_diff_check.log"), "tampered").unwrap();
    let flat_tampered = run_projectless(&["report-verify", "--input", index_str]);
    let grouped_tampered = run_projectless(&["report", "verify", "--input", index_str]);
    assert_failure(&flat_tampered);
    assert_eq!(flat_tampered.status.code(), grouped_tampered.status.code());
    assert_eq!(flat_tampered.stderr, grouped_tampered.stderr);
}
