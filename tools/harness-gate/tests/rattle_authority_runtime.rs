//! End-to-end runtime wiring integration tests for `authority_runtime`.
//!
//! - When `GATEHOUSE_RATTLE_AUTHORITY` is unset, verifies the default Rust
//!   fast-path succeeds without spawning any subprocess.
//! - When `GATEHOUSE_RATTLE_AUTHORITY` IS set (with optional
//!   `GATEHOUSE_RATTLE_AUTHORITY_SHA256` and `GATEHOUSE_RATTLE_AUTHORITY_MODE`),
//!   exercises live `quality::{comparison, ratchet, policy}` paths and real
//!   `harness-gate verify` subprocesses under BOTH `enforce` and `shadow`
//!   modes, plus fail-closed rejection on bad SHA-256 or invalid/orphan mode.

use gatehouse_verified_kernels::comparison::CmpOrder;
use gatehouse_verified_kernels::evidence::EvidenceVerdict;
use gatehouse_verified_kernels::lease::{
    AcquireExistingDecision, CleanupDecision, ProcessObservation, ReportGuardState,
};
use gatehouse_verified_kernels::plan::{PlanCertVerdict, PlanNodeClass};
use gatehouse_verified_kernels::scheduler::{
    CompletionInput, DispatchVerdict, NodeWaiverPolicy, SchedulerNodeState,
};
use gatehouse_verified_kernels::verdict::{GateVerdict, StepOutcome, WaiverDecision};
use harness_gate::quality::authority_runtime::{self, AuthorityMode, ENV_AUTHORITY_MODE};
use harness_gate::quality::policy::{self, GateResult, GateState};
use harness_gate::quality::ratchet;
use harness_gate::quality::rattle_authority::{
    PlanEdgeCheckInput, PlanNodeCheckInput, ENV_AUTHORITY_BIN, ENV_AUTHORITY_SHA256,
};
use serde_json::json;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn exercise_quality_runtime_paths() {
    // 1. comparison::compare (u64 ratio + >u64::MAX decimal exercising compare_canonical_digits)
    assert!(policy::compare(
        &json!({"type": "ratio", "covered": 80, "total": 100}),
        "ge",
        &json!({"type": "ratio", "covered": 4, "total": 5}),
    )
    .expect("ratio comparison must succeed"));
    assert!(!policy::compare(
        &json!({"type": "ratio", "covered": 79, "total": 100}),
        "ge",
        &json!({"type": "ratio", "covered": 4, "total": 5}),
    )
    .expect("ratio comparison must succeed"));
    assert!(policy::compare(
        &json!({"type": "decimal", "value": "999999999999999999999999999999.0001"}),
        "gt",
        &json!({"type": "decimal", "value": "999999999999999999999999999999"}),
    )
    .expect("big-decimal canonical digit comparison must succeed"));

    // 2. ratchet::decision (New, Improved, Regressed, LegacyInfo)
    let rule = json!({
        "id": "app.coverage",
        "metric": "coverage.line",
        "operator": "ge",
        "limit": {"type": "ratio", "covered": 80, "total": 100},
        "required": true,
        "on_violation": "fail",
        "ratchet": {"allow_legacy_debt": true, "deny_regression": true}
    });
    let head_pass = json!({"type": "ratio", "covered": 85, "total": 100});
    let head_fail = json!({"type": "ratio", "covered": 70, "total": 100});
    let base_fail = json!({"type": "ratio", "covered": 65, "total": 100});

    let (st_new, _) = ratchet::decision(&rule, &head_pass, None).expect("ratchet new pass");
    assert_eq!(st_new, "pass");
    let (st_leg, meta_leg) =
        ratchet::decision(&rule, &head_fail, Some(&base_fail)).expect("ratchet legacy improved");
    assert_eq!(st_leg, "informational");
    assert_eq!(meta_leg["trend"], "improved");
    assert_eq!(meta_leg["legacy_debt_allowed"], true);

    let (st_reg, meta_reg) =
        ratchet::decision(&rule, &base_fail, Some(&head_fail)).expect("ratchet regressed");
    assert_eq!(st_reg, "fail");
    assert_eq!(meta_reg["regression"], true);

    // 3. policy::aggregate (validates policy_combination_valid + fold_policy_contributions)
    let policy_doc = json!({
        "schema": "harness-policy/v1",
        "rules": [
            {
                "id": "app.coverage",
                "metric": "coverage.line",
                "operator": "ge",
                "limit": {"type": "ratio", "covered": 80, "total": 100},
                "required": true,
                "on_violation": "fail",
                "remediation_classes": ["test"],
                "scope": {"kind": "project"}
            },
            {
                "id": "app.info",
                "metric": "coverage.line",
                "operator": "ge",
                "limit": {"type": "ratio", "covered": 80, "total": 100},
                "required": false,
                "on_violation": "informational",
                "remediation_classes": ["test"],
                "scope": {"kind": "project"}
            }
        ]
    });
    let pass_agg = policy::aggregate(
        &policy_doc,
        &[
            GateResult {
                policy: "app.coverage".into(),
                subject: None,
                state: GateState::Pass,
                reason: "ok".into(),
                record: json!({}),
            },
            GateResult {
                policy: "app.info".into(),
                subject: None,
                state: GateState::Fail,
                reason: "advisory".into(),
                record: json!({}),
            },
        ],
    )
    .expect("aggregate pass must succeed");
    assert_eq!(pass_agg["state"], "pass");

    let fail_agg = policy::aggregate(
        &policy_doc,
        &[GateResult {
            policy: "app.coverage".into(),
            subject: None,
            state: GateState::Fail,
            reason: "below threshold".into(),
            record: json!({}),
        }],
    )
    .expect("aggregate fail must succeed");
    assert_eq!(fail_agg["state"], "fail");

    // 4. Direct runtime dispatch across remaining kernels & loops
    assert!(matches!(
        authority_runtime::compare_canonical_digits(b"99", b"100").unwrap(),
        CmpOrder::Less
    ));
    assert!(matches!(
        authority_runtime::evaluate_waiver(false, true, false, 10, 0, 20, 0).unwrap(),
        WaiverDecision::Valid
    ));
    assert!(matches!(
        authority_runtime::evaluate_gate_steps(&[StepOutcome::Pass, StepOutcome::Waived], true)
            .unwrap(),
        GateVerdict::Waived
    ));
    assert!(matches!(
        authority_runtime::fold_evidence_verdicts(&[
            EvidenceVerdict::Complete,
            EvidenceVerdict::Complete
        ])
        .unwrap(),
        EvidenceVerdict::Complete
    ));
    let nodes = [
        PlanNodeCheckInput {
            pos: 0,
            kind: PlanNodeClass::SecretScan,
            dep_count: 0,
            has_secret_dep: false,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 1,
            kind: PlanNodeClass::ArchitectureAudit,
            dep_count: 1,
            has_secret_dep: true,
            has_audit_dep: false,
        },
    ];
    let edges = [PlanEdgeCheckInput {
        node_pos: 1,
        dep_pos: Some(0),
    }];
    assert!(matches!(
        authority_runtime::verify_plan_certificate_batch(2, 1, 1, 2, &nodes, &edges).unwrap(),
        PlanCertVerdict::Valid
    ));
    assert!(matches!(
        authority_runtime::evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 0, 2).unwrap(),
        DispatchVerdict::AllowDispatch
    ));
    assert!(matches!(
        authority_runtime::transition_on_completion(
            SchedulerNodeState::Running,
            CompletionInput::Failed,
            true
        )
        .unwrap(),
        SchedulerNodeState::Passed
    ));
    assert!(matches!(
        authority_runtime::evaluate_node_waiver_policy(true, 1, 1).unwrap(),
        NodeWaiverPolicy::BuiltinWaiverForbidden
    ));
    assert!(matches!(
        authority_runtime::decide_acquire_existing(true, 100, 0, ProcessObservation::Dead, true)
            .unwrap(),
        AcquireExistingDecision::RejectRetainedReport
    ));
    assert!(matches!(
        authority_runtime::decide_cleanup(
            ReportGuardState::GuardAcquired,
            0,
            999,
            ProcessObservation::Dead,
            true
        )
        .unwrap(),
        CleanupDecision::ReclaimStale
    ));
}

fn create_minimal_project(root: &Path) {
    let init = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(root)
        .args(["init", "--preset", "generic"])
        .env_remove(ENV_AUTHORITY_BIN)
        .env_remove(ENV_AUTHORITY_SHA256)
        .env_remove(ENV_AUTHORITY_MODE)
        .output()
        .expect("spawn harness-gate init");
    assert!(
        init.status.success(),
        "harness-gate init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let flow = r#"
version = 2
[project]
name = "rattle-runtime-smoke"
default_profile = "full"
hook_profile = "hook"
[paths]
reports = ".harness-gate/reports"
audit_config = ".harness-gate/audit.toml"
secrets_config = ".harness-gate/secrets.toml"
[scope]
unmatched = "all"
[[scope.rules]]
patterns = ["**"]
components = ["project"]
[[steps]]
id = "project.ok"
label = "ok step"
component = "project"
profiles = ["full", "hook"]
program = "echo"
args = ["ok"]
cwd = "{root}"
log = "ok.log"
timeout_secs = 10
"#;
    fs::write(root.join(".harness-gate/flow.toml"), flow).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/app.txt"), "hello gatehouse\n").unwrap();
    for args in [
        ["init", "--quiet"].as_slice(),
        ["config", "user.name", "Test"].as_slice(),
        ["config", "user.email", "test@example.invalid"].as_slice(),
        ["add", "."].as_slice(),
        ["commit", "--quiet", "-m", "init"].as_slice(),
    ] {
        let status = Command::new("git")
            .current_dir(root)
            .args(args)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    }
}

fn run_cli_verify(
    project_root: &Path,
    bin: Option<&str>,
    sha256: Option<&str>,
    mode: Option<&str>,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_harness-gate"));
    cmd.arg("--project-root")
        .arg(project_root)
        .args(["verify", "--profile", "full", "--all"])
        .env_remove(ENV_AUTHORITY_BIN)
        .env_remove(ENV_AUTHORITY_SHA256)
        .env_remove(ENV_AUTHORITY_MODE);
    if let Some(v) = bin {
        cmd.env(ENV_AUTHORITY_BIN, v);
    }
    if let Some(v) = sha256 {
        cmd.env(ENV_AUTHORITY_SHA256, v);
    }
    if let Some(v) = mode {
        cmd.env(ENV_AUTHORITY_MODE, v);
    }
    cmd.output().expect("spawn harness-gate CLI")
}

#[test]
fn rattle_authority_runtime_wiring_and_fail_closed_modes() {
    let env_bin = env::var(ENV_AUTHORITY_BIN).ok().filter(|v| !v.is_empty());
    let env_sha = env::var(ENV_AUTHORITY_SHA256)
        .ok()
        .filter(|v| !v.is_empty());

    if env_bin.is_none() {
        assert_eq!(
            authority_runtime::configured_mode().expect("unset env must select Rust mode"),
            AuthorityMode::Rust
        );
        exercise_quality_runtime_paths();
        return;
    }

    let bin_path = env_bin.as_deref().unwrap();
    let mode = authority_runtime::configured_mode().expect("valid env configuration");
    assert!(matches!(
        mode,
        AuthorityMode::Enforce | AuthorityMode::Shadow
    ));

    // In-process live execution against the configured Rattle authority binary.
    exercise_quality_runtime_paths();
    authority_runtime::reset_cached_session();

    // End-to-end CLI `harness-gate verify` runs in isolated subprocesses.
    let dir = tempdir().unwrap();
    create_minimal_project(dir.path());

    for cli_mode in ["enforce", "shadow"] {
        let out = run_cli_verify(
            dir.path(),
            Some(bin_path),
            env_sha.as_deref(),
            Some(cli_mode),
        );
        assert!(
            out.status.success(),
            "harness-gate verify failed in {cli_mode} mode: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    // Mismatched SHA-256 must fail closed.
    let wrong_sha = "0".repeat(64);
    let bad_sha = run_cli_verify(
        dir.path(),
        Some(bin_path),
        Some(&wrong_sha),
        Some("enforce"),
    );
    assert!(
        !bad_sha.status.success(),
        "mismatched SHA-256 must fail closed"
    );

    // Invalid mode must fail closed.
    let bad_mode = run_cli_verify(
        dir.path(),
        Some(bin_path),
        env_sha.as_deref(),
        Some("bogus"),
    );
    assert!(
        !bad_mode.status.success(),
        "invalid GATEHOUSE_RATTLE_AUTHORITY_MODE must fail closed"
    );

    // Orphan mode without binary must fail closed.
    let orphan_mode = run_cli_verify(dir.path(), None, None, Some("enforce"));
    assert!(
        !orphan_mode.status.success(),
        "MODE without BIN must fail closed"
    );
}
