use super::parser::parse_result_count;
use super::*;
use crate::config::{FlowConfig, ParserConfig, ServiceConfig};
use crate::error::CodedError;
use crate::test_support::TestWorkspace;
use std::fs;
use std::path::PathBuf;

#[test]
fn configurable_regex_parser_counts_multiple_outputs() {
    let parser = ParserConfig::Regex {
        patterns: vec![r"(?m)^running ([0-9]+) tests?$".into()],
        capture: 1,
        minimum: 1,
    };
    let log = "running 3 tests\n...\nrunning 2 tests\n";
    assert_eq!(parse_result_count(log, &parser).expect("count"), (5, 1));
}

#[test]
fn a_new_test_framework_can_supply_its_own_pattern() {
    let parser = ParserConfig::Regex {
        patterns: vec![r"passed: ([0-9]+)".into()],
        capture: 1,
        minimum: 2,
    };
    assert_eq!(
        parse_result_count("passed: 7", &parser).expect("count"),
        (7, 2)
    );
}

#[test]
fn regex_parser_ignores_ansi_color_sequences() {
    let parser = ParserConfig::Regex {
        patterns: vec![r"Tests\s+([0-9]+) passed".into()],
        capture: 1,
        minimum: 1,
    };
    let log = "\u{1b}[1mTests\u{1b}[22m  \u{1b}[32m58 passed\u{1b}[39m";
    assert_eq!(parse_result_count(log, &parser).expect("count"), (58, 1));
}

#[test]
fn service_failure_does_not_skip_unrelated_steps() {
    let workspace = TestWorkspace::new("verify");
    crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
    let flow_path = workspace.root.join(".harness-gate/flow.toml");
    let source = fs::read_to_string(&flow_path).expect("read fixture config");
    let mut config: FlowConfig = toml::from_str(&source).expect("parse fixture config");
    let source_env = "HARNESS_GATE_MISSING_TEST".to_string();
    assert!(std::env::var_os(&source_env).is_none());
    config.services.insert(
        "missing-service".into(),
        ServiceConfig::Environment {
            source_env,
            inject_env: "TEST_SERVICE_URL".into(),
        },
    );
    config.steps[0].services = vec!["missing-service".into()];
    config.steps[1].profiles.insert("full".into());
    fs::write(
        &flow_path,
        toml::to_string_pretty(&config).expect("serialize fixture config"),
    )
    .expect("write fixture config");
    workspace.init_git();
    let project = Project::discover(Some(workspace.root.clone()), None).expect("discover fixture");

    let report = run(&project, ScopeResult::all(&project), "full", false).expect("verify fixture");

    assert!(!report.passed);
    assert!(report
        .steps
        .iter()
        .any(|step| step.label == "staged Git whitespace check" && step.passed));
    let json: serde_json::Value = serde_json::from_slice(
        &fs::read(
            workspace
                .root
                .join(".harness-gate/reports/test_result.json"),
        )
        .expect("read verification report"),
    )
    .expect("parse verification report");
    assert_eq!(json["services"][0]["id"], "missing-service");
    assert_eq!(json["services"][0]["status"], "CLEANED");
}

#[cfg(unix)]
#[test]
fn independent_steps_run_in_parallel_and_publish_in_plan_order() {
    let (_workspace, mut project) = generic_project("verify-parallel");
    project.config.execution.parallel = true;
    project.config.execution.max_parallel = Some(2);
    for step in &mut project.config.steps {
        step.profiles.insert("full".into());
        step.program = "sh".into();
    }
    project.config.steps[0].args = vec![
        "-c".into(),
        "touch parallel-a.started; i=0; while [ ! -f parallel-b.started ] && [ \"$i\" -lt 200 ]; do i=$((i + 1)); sleep 0.01; done; [ -f parallel-b.started ]".into(),
    ];
    project.config.steps[1].args = vec![
        "-c".into(),
        "touch parallel-b.started; i=0; while [ ! -f parallel-a.started ] && [ \"$i\" -lt 200 ]; do i=$((i + 1)); sleep 0.01; done; [ -f parallel-a.started ]".into(),
    ];

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("parallel verification should pass");

    assert!(report.passed, "both concurrent handshakes must complete");
    assert!(project.root.join("parallel-a.started").is_file());
    assert!(project.root.join("parallel-b.started").is_file());
    let labels = report
        .steps
        .iter()
        .map(|step| step.label.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        labels,
        vec![
            "secret scan",
            "architecture audit",
            "Git whitespace check",
            "staged Git whitespace check",
        ]
    );
}

#[test]
fn adapter_failures_choose_primary_by_plan_order() {
    use super::plan::{BuiltinGate, PlanNode, PlanNodeKind, VerificationPlan};
    use super::scheduler::{primary_failure, SchedulerError, SchedulerFailure};

    let nodes = vec![
        PlanNode {
            id: "first".into(),
            label: "first".into(),
            kind: PlanNodeKind::Builtin(BuiltinGate::SecretScan),
            depends_on: vec![],
            step: None,
        },
        PlanNode {
            id: "second".into(),
            label: "second".into(),
            kind: PlanNodeKind::Builtin(BuiltinGate::ArchitectureAudit),
            depends_on: vec![],
            step: None,
        },
    ];
    let plan = VerificationPlan { nodes };
    let failures = vec![
        SchedulerFailure {
            node_id: "second".into(),
            error: SchedulerError::Execution(anyhow::anyhow!("second")),
        },
        SchedulerFailure {
            node_id: "first".into(),
            error: SchedulerError::Execution(anyhow::anyhow!("first")),
        },
    ];
    let primary = primary_failure(&plan, failures).expect("primary failure");
    assert_eq!(primary.node_id, "first");
    assert!(matches!(primary.error, SchedulerError::Execution(_)));
}

#[cfg(unix)]
#[test]
fn timeout_is_a_failed_step_with_timeout_evidence() {
    let (_workspace, mut project) = generic_project("verify-timeout");
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec!["-c".into(), "sleep 2".into()];
    project.config.steps[0].timeout_secs = 0;

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("timeout is a reported verification failure");
    let step = report
        .steps
        .iter()
        .find(|step| step.label == project.config.steps[0].label)
        .expect("timed out step");
    assert!(!step.passed);
    assert!(step.timed_out);
    assert_eq!(step.detail.as_deref(), Some("timed out"));
}

#[cfg(unix)]
#[test]
fn failed_external_node_blocks_only_its_descendants() {
    let (workspace, mut project) = generic_project("verify-branch-failure");
    let first_id = project.config.steps[0].id.clone();
    let marker = workspace.root.join("independent-ran");
    project.config.steps[0].profiles.insert("full".into());
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec!["-c".into(), "exit 3".into()];
    project.config.steps[1].profiles.insert("full".into());
    project.config.steps[1].depends_on = vec![first_id];
    project.config.steps[1].program = "sh".into();
    project.config.steps[1].args = vec!["-c".into(), "exit 0".into()];
    project.config.steps.push(crate::config::StepConfig {
        id: "project.independent".into(),
        label: "independent branch".into(),
        component: "project".into(),
        profiles: ["full".to_string()].into_iter().collect(),
        program: "sh".into(),
        args: vec!["-c".into(), format!("touch {}", marker.display())],
        cwd: "{root}".into(),
        log: "independent.log".into(),
        timeout_secs: 60,
        timeout_env: None,
        parser: None,
        services: vec![],
        remove_env: vec![],
        depends_on: vec![],
        kind: None,
        gate_type: None,
        runner: None,
        input: crate::config::StepInput::Snapshot,
        cache: None,
    });

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("dependency-local failure is reportable");
    assert!(!report.passed);
    assert!(marker.is_file(), "independent branch should continue");
    assert!(report
        .steps
        .iter()
        .any(|step| step.label == "independent branch" && step.passed));
    assert!(!report
        .steps
        .iter()
        .any(|step| step.label == project.config.steps[1].label));
    let json: serde_json::Value = serde_json::from_slice(
        &fs::read(
            workspace
                .root
                .join(".harness-gate/reports/test_result.json"),
        )
        .expect("read verification report"),
    )
    .expect("parse verification report");
    assert_eq!(
        json["skipped_steps"][0]["label"],
        project.config.steps[1].label
    );
    assert_eq!(
        json["skipped_steps"][0]["reason"],
        "blocked by a failed prerequisite"
    );
}

fn generic_project(name: &str) -> (TestWorkspace, Project) {
    let workspace = TestWorkspace::new(name);
    crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
    workspace.init_git();
    let project = Project::discover(Some(workspace.root.clone()), None).expect("discover fixture");
    (workspace, project)
}

#[test]
fn explicit_builtin_labels_are_preserved_in_the_report() {
    let (_workspace, mut project) = generic_project("verify-explicit-gate-labels");
    let mut secret = project.config.steps[0].clone();
    secret.id = "builtin.secret-scan".into();
    secret.label = "repository secret policy".into();
    secret.component.clear();
    secret.program.clear();
    secret.args.clear();
    secret.cwd.clear();
    secret.log.clear();
    secret.timeout_secs = 0;
    secret.timeout_env = None;
    secret.parser = None;
    secret.services.clear();
    secret.remove_env.clear();
    secret.depends_on.clear();
    secret.kind = Some("builtin-gate".into());
    secret.gate_type = Some("secret-scan".into());

    let mut audit = secret.clone();
    audit.id = "builtin.architecture-audit".into();
    audit.label = "architecture policy".into();
    audit.gate_type = Some("architecture-audit".into());
    project.config.steps.extend([secret, audit]);

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("explicit built-in gates should execute");
    let labels = report
        .steps
        .iter()
        .map(|step| step.label.as_str())
        .collect::<Vec<_>>();
    assert!(labels.contains(&"repository secret policy"));
    assert!(labels.contains(&"architecture policy"));
    assert!(!labels.contains(&"secret scan"));
    assert!(!labels.contains(&"architecture audit"));
}

#[test]
fn non_zero_step_retains_exit_detail_and_log() {
    let (workspace, mut project) = generic_project("verify-non-zero");
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec!["-c".into(), "exit 7".into()];
    let report = run(&project, ScopeResult::all(&project), "full", false).expect("verify fixture");
    let step = report
        .steps
        .iter()
        .find(|step| step.label == project.config.steps[0].label)
        .expect("failed step");
    assert!(!step.passed);
    assert_eq!(step.detail.as_deref(), Some("exit code 7"));
    assert!(PathBuf::from(&step.log).is_file());
    assert!(workspace
        .root
        .join(".harness-gate/reports/test_result.json")
        .is_file());
}

#[test]
fn verification_runs_use_distinct_invocation_evidence_directories() {
    let (workspace, project) = generic_project("verify-invocations");
    let first =
        run(&project, ScopeResult::all(&project), "full", false).expect("first verification");
    let second =
        run(&project, ScopeResult::all(&project), "full", false).expect("second verification");

    assert_ne!(first.invocation_id, second.invocation_id);
    for report in [&first, &second] {
        let directory = PathBuf::from(&report.report_directory);
        assert!(directory.is_dir(), "invocation directory should exist");
        assert!(directory.join("invocation.json").is_file());
        assert!(directory.join("test_result.json").is_file());
        assert!(report.steps.iter().all(|step| {
            step.step_id.is_some()
                && step.invocation_id.as_deref() == Some(report.invocation_id.as_str())
                && step.attempt == Some(1)
        }));
    }
    assert!(workspace
        .root
        .join(".harness-gate/reports/test_result.json")
        .is_file());
}

#[test]
fn parser_failure_marks_step_failed() {
    let (_workspace, mut project) = generic_project("verify-parser-failure");
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec!["-c".into(), "printf 'done\\n'".into()];
    project.config.parsers.insert(
        "required-count".into(),
        ParserConfig::Regex {
            patterns: vec!["count: ([0-9]+)".into()],
            capture: 1,
            minimum: 1,
        },
    );
    project.config.steps[0].parser = Some("required-count".into());
    let report = run(&project, ScopeResult::all(&project), "full", false).expect("verify fixture");
    let step = report
        .steps
        .iter()
        .find(|step| step.label == project.config.steps[0].label)
        .expect("parsed step");
    assert!(!step.passed);
    assert_eq!(
        step.failure_code.map(|code| code.to_string()).as_deref(),
        Some("RESULT_ZERO")
    );
    assert_eq!(
        step.parser.as_ref().map(|parser| parser.mode.as_str()),
        Some("regex")
    );
    assert!(step
        .detail
        .as_deref()
        .unwrap_or_default()
        .contains("expected at least 1"));
}

#[cfg(unix)]
#[test]
fn json_parser_compatibility_preserves_success_zero_partial_and_command_failures() {
    fn run_json_fixture(
        name: &str,
        output: &str,
        parser: ParserConfig,
        exit_status: i32,
    ) -> crate::verify::VerificationReport {
        let (_workspace, mut project) = generic_project(name);
        project.config.steps[0].program = "sh".into();
        project.config.steps[0].args = vec![
            "-c".into(),
            format!("printf '%s' '{output}'; exit {exit_status}"),
        ];
        project.config.parsers.insert("json-results".into(), parser);
        project.config.steps[0].parser = Some("json-results".into());
        run(&project, ScopeResult::all(&project), "full", false).expect("verify fixture")
    }

    let success = run_json_fixture(
        "verify-json-success",
        r#"{"results":[{},{}]}"#,
        ParserConfig::Json {
            count_path: None,
            minimum: 2,
        },
        0,
    );
    let success_step = success
        .steps
        .iter()
        .find(|step| step.label == "Git whitespace check")
        .expect("success fixture step");
    assert!(success.passed);
    assert!(success_step.passed);
    assert_eq!(success_step.failure_code, None);
    assert_eq!(
        success_step.parser.as_ref().map(|parser| (
            parser.observed,
            parser.minimum,
            parser.complete
        )),
        Some((2, 2, true))
    );

    let zero = run_json_fixture(
        "verify-json-zero",
        r#"{"results":[]}"#,
        ParserConfig::Json {
            count_path: None,
            minimum: 1,
        },
        0,
    );
    let zero_step = zero
        .steps
        .iter()
        .find(|step| step.label == "Git whitespace check")
        .expect("zero fixture step");
    assert!(!zero.passed);
    assert_eq!(
        zero_step
            .failure_code
            .map(|code| code.to_string())
            .as_deref(),
        Some("RESULT_ZERO")
    );
    assert_eq!(
        zero_step
            .parser
            .as_ref()
            .map(|parser| (parser.observed, parser.minimum, parser.complete)),
        Some((0, 1, false))
    );

    let partial = run_json_fixture(
        "verify-json-partial",
        r#"{"results":[{}]}"#,
        ParserConfig::Json {
            count_path: None,
            minimum: 2,
        },
        0,
    );
    let partial_step = partial
        .steps
        .iter()
        .find(|step| step.label == "Git whitespace check")
        .expect("partial fixture step");
    assert!(!partial.passed);
    assert_eq!(
        partial_step
            .failure_code
            .map(|code| code.to_string())
            .as_deref(),
        Some("RESULT_PARTIAL")
    );
    assert_eq!(
        partial_step.parser.as_ref().map(|parser| (
            parser.observed,
            parser.minimum,
            parser.complete
        )),
        Some((1, 2, false))
    );

    let command_failure = run_json_fixture(
        "verify-json-command-failure",
        r#"{"results":[{},{}]}"#,
        ParserConfig::Json {
            count_path: None,
            minimum: 1,
        },
        7,
    );
    let command_failure_step = command_failure
        .steps
        .iter()
        .find(|step| step.label == "Git whitespace check")
        .expect("command failure fixture step");
    assert!(!command_failure.passed);
    assert!(!command_failure_step.passed);
    assert_eq!(command_failure_step.failure_code, None);
    assert!(command_failure_step
        .detail
        .as_deref()
        .is_some_and(|detail| detail.contains("exit code 7")));
    assert!(
        command_failure_step.parser.is_none(),
        "a command failure must not be masked by parser success"
    );
}

#[cfg(unix)]
#[test]
fn json_parser_explicit_numeric_path_preserves_count_and_minimum() {
    let (_workspace, mut project) = generic_project("verify-json-explicit-number");
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec![
        "-c".into(),
        r#"printf '%s' '{"summary":{"total":3},"results":[]}'"#.into(),
    ];
    project.config.parsers.insert(
        "json-results".into(),
        ParserConfig::Json {
            count_path: Some("summary.total".into()),
            minimum: 3,
        },
    );
    project.config.steps[0].parser = Some("json-results".into());

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("explicit numeric JSON fixture");
    let step = report
        .steps
        .iter()
        .find(|step| step.label == "Git whitespace check")
        .expect("explicit numeric fixture step");
    assert!(report.passed);
    assert!(step.passed);
    assert_eq!(
        step.parser
            .as_ref()
            .map(|parser| (parser.observed, parser.minimum, parser.complete)),
        Some((3, 3, true))
    );
}

#[test]
fn gate_failure_writes_compatible_report() {
    let (workspace, project) = generic_project("verify-gate-failure");
    let token = format!("{}{}", "ghp_", "123456789012345678901234567890123456");
    fs::write(
        workspace.root.join("leaked.txt"),
        format!("token = \\\"{token}\\\"\\n"),
    )
    .expect("write secret fixture");
    let report = run(&project, ScopeResult::all(&project), "full", false).expect("gate report");
    assert!(!report.passed);
    assert!(report
        .steps
        .iter()
        .any(|step| step.label == "secret scan" && !step.passed));
    assert!(workspace
        .root
        .join(".harness-gate/reports/test_result.json")
        .is_file());
    assert!(workspace
        .root
        .join(".harness-gate/reports/test_result.md")
        .is_file());
}

#[test]
fn builtin_adapter_failure_writes_report_before_returning_error() {
    let (workspace, mut project) = generic_project("verify-builtin-adapter-failure");
    // Keep discovery valid, then make the audit adapter fail at execution time.
    project.audit_config = workspace.root.join(".harness-gate");
    let error = run(&project, ScopeResult::all(&project), "full", false)
        .expect_err("audit adapter failure should retain its typed error");
    assert!(matches!(error, VerifyError::Audit(_)));
    let report_path = workspace
        .root
        .join(".harness-gate/reports/test_result.json");
    assert!(report_path.is_file());
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(report_path).expect("read failed-gate report"))
            .expect("parse failed-gate report");
    assert_eq!(report["passed"], false);
    assert!(report["steps"].as_array().is_some_and(|steps| {
        steps.iter().any(|step| {
            step["label"] == "architecture audit"
                && step["passed"] == false
                && step["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("audit"))
        })
    }));
}

#[test]
fn report_write_failure_returns_error() {
    let (workspace, mut project) = generic_project("verify-report-failure");
    let report_path = workspace.root.join(".harness-gate/reports");
    fs::create_dir_all(&report_path).expect("create report directory");
    fs::create_dir(report_path.join("test_result.json")).expect("block JSON report");
    project.reports = report_path;
    let error =
        run(&project, ScopeResult::all(&project), "full", false).expect_err("report must fail");
    assert!(matches!(error, VerifyError::Report { .. }));
}

#[test]
fn report_publication_error_precedes_gate_adapter_error_and_preserves_invocation_evidence() {
    let (workspace, mut project) = generic_project("verify-gate-report-precedence");
    project.audit_config = workspace.root.join("unreadable-audit");
    fs::create_dir(&project.audit_config).unwrap();
    fs::create_dir_all(project.reports.join("test_result.json")).unwrap();
    let error = run(&project, ScopeResult::all(&project), "full", false).unwrap_err();
    assert!(matches!(error, VerifyError::Report { .. }));
    assert_eq!(error.code(), "E1404");
    let invocations = fs::read_dir(project.reports.join("invocations")).unwrap();
    let paths = invocations
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(paths.len(), 1);
    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(paths[0].join("test_result.json")).unwrap()).unwrap();
    assert_eq!(json["passed"], false);
    let steps = json["steps"].as_array().unwrap();
    assert!(steps
        .iter()
        .any(|step| step["label"] == "architecture audit" && step["passed"] == false));
    assert!(steps.iter().all(|step| step["cancelled"] == false));
    assert_eq!(json["evidence_complete"], false);
    assert!(!json["failures"].as_array().unwrap().is_empty());
    assert!(!paths[0].join("manifest.json").exists());
}

#[test]
fn legacy_webhook_configuration_keeps_verification_local() {
    let (workspace, mut project) = generic_project("verify-webhook-failure");
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let address = listener.local_addr().expect("listener address");
    project.config.notifications.webhooks = vec![crate::config::WebhookConfig {
        url: format!("http://{address}/notify"),
        allowed_hosts: vec![address.ip().to_string()],
        on_failure: true,
        on_success: true,
    }];
    let report = run(&project, ScopeResult::all(&project), "full", false).expect("local report");
    let saved: serde_json::Value = serde_json::from_slice(
        &fs::read(
            workspace
                .root
                .join(".harness-gate/reports/test_result.json"),
        )
        .expect("saved result"),
    )
    .expect("parse saved result");
    assert!(saved["evidence_complete"].as_bool().expect("evidence flag"));
    assert_eq!(saved["passed"], report.passed);
    assert_eq!(
        saved["quality"],
        serde_json::to_value(&report.quality).expect("quality report")
    );
    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "legacy webhook configuration must not contact its endpoint"
    );
}

#[cfg(unix)]
#[test]
fn serial_shared_service_steps_execute_once_in_declaration_order() {
    for (parallel, max_parallel) in [(false, None), (true, Some(1))] {
        let (_workspace, mut project) = generic_project("verify-serial-shared-service");
        project.config.execution.parallel = parallel;
        project.config.execution.max_parallel = max_parallel;
        project.config.services.insert(
            "shared".into(),
            ServiceConfig::Environment {
                source_env: "PATH".into(),
                inject_env: "SHARED_TEST_PATH".into(),
            },
        );
        for step in &mut project.config.steps {
            step.services = vec!["shared".into()];
            step.profiles.insert("full".into());
            step.program = "sh".into();
        }
        fs::write(project.root.join("first.sh"),
            "test -n \"$SHARED_TEST_PATH\" && mkdir exclusive && sleep 0.05 && echo first > order && rmdir exclusive").expect("first script");
        fs::write(project.root.join("second.sh"),
            "test -n \"$SHARED_TEST_PATH\" && mkdir exclusive && test \"$(cat order)\" = first && echo second >> order && rmdir exclusive").expect("second script");
        project.config.steps[0].args = vec!["first.sh".into()];
        project.config.steps[1].args = vec!["second.sh".into()];
        let source = toml::to_string_pretty(&project.config).expect("serialize");
        project.config =
            FlowConfig::from_source(&source).expect("production loader accepts serial sharing");
        let report = run(&project, ScopeResult::all(&project), "full", false).expect("verify");
        assert!(report.passed);
        assert_eq!(
            fs::read_to_string(project.root.join("order")).expect("execution order"),
            "first\nsecond\n"
        );
    }
}

#[test]
fn poisoned_service_manager_blocks_execution_with_setup_failure() {
    let (_workspace, mut project) = generic_project("poisoned-service-manager");
    project.config.services.insert(
        "fixture-service".into(),
        ServiceConfig::Environment {
            source_env: "PATH".into(),
            inject_env: "FIXTURE_SERVICE_PATH".into(),
        },
    );
    project.config.steps[0].services = vec!["fixture-service".into()];
    let services = std::sync::Mutex::new(ServiceManager::new(&project));
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = services.lock().unwrap();
        panic!("fixture service-manager owner failed");
    }));
    assert!(poisoned.is_err());
    let result =
        super::steps::run_configured_step(&project, &project.config.steps[0], &services).unwrap();
    assert!(!result.passed);
    assert_eq!(result.failure_code, Some(FailureCode::ServiceSetupFailure));
    assert!(result.detail.unwrap().contains("poisoned"));
    assert!(result.log.is_empty(), "command was not dispatched");
}

#[cfg(unix)]
#[test]
fn command_log_allocation_rejects_escapes_and_creates_only_confined_directories() {
    use std::os::unix::fs::symlink;
    let (_workspace, mut project) = generic_project("command-log-boundary");
    project.prepare().unwrap();
    let outside = TestWorkspace::new("outside-command-logs");
    assert!(super::steps::log(&project, "../escape.log").is_err());
    let reports = project.reports.clone();
    project.reports = outside.root.clone();
    assert!(super::steps::log(&project, "check.log").is_err());
    project.reports = reports;
    let logs = project.reports.join("logs");
    fs::remove_dir(&logs).unwrap(); // Empty directory owned by this fresh fixture.
    let path = super::steps::log(&project, "check.log").unwrap();
    assert_eq!(path, logs.join("check.log"));
    assert!(logs.is_dir());
    fs::remove_dir(&logs).unwrap();
    symlink(&outside.root, &logs).unwrap();
    assert!(super::steps::log(&project, "check.log").is_err());
    fs::remove_file(&logs).unwrap(); // Only the fixture's link; its target is retained.
    fs::create_dir(&logs).unwrap();
    let protected = outside.root.join("protected.log");
    fs::write(&protected, "untouched").unwrap();
    symlink(&protected, logs.join("check.log")).unwrap();
    assert!(super::steps::log(&project, "check.log").is_err());
    assert_eq!(fs::read_to_string(protected).unwrap(), "untouched");
}

#[test]
fn waiver_validation_and_application_enforce_all_kernel_decisions() {
    use crate::config::WaiverConfig;
    use crate::process::TaskResult;
    use std::collections::BTreeSet;

    fn make_waiver(
        step: &str,
        scope: Option<&str>,
        owner: &str,
        approved_by: &str,
        expires_at: &str,
        revoked: bool,
    ) -> WaiverConfig {
        WaiverConfig {
            id: "waiver-1".into(),
            step: step.into(),
            scope: scope.map(str::to_string),
            risk: "low".into(),
            reason: "fixture".into(),
            owner: owner.into(),
            approved_by: approved_by.into(),
            created_at: "2025-01-01T00:00:00Z".into(),
            expires_at: expires_at.into(),
            compensating_control: "manual-review".into(),
            revoked,
        }
    }

    fn failed_result() -> TaskResult {
        TaskResult {
            cache: None,
            step_id: Some("check".into()),
            invocation_id: None,
            attempt: Some(1),
            started_at: None,
            finished_at: None,
            label: "check".into(),
            passed: false,
            timed_out: false,
            cancelled: false,
            duration_ms: 1,
            log: String::new(),
            detail: Some("exit code 1".into()),
            failure_code: None,
            attempts: Vec::new(),
            flaky: false,
            retry_class: None,
            parser: None,
            waived: false,
            waiver: None,
            runner: None,
        }
    }

    let (_workspace, mut project) = generic_project("verify-waiver-kernel");
    let step_id = project.config.steps[0].id.clone();
    let future = "2099-01-01T00:00:00Z";
    let past = "2020-01-01T00:00:00Z";
    let mut components: BTreeSet<String> = ScopeResult::all(&project).components;
    components.insert("core".into());
    let scoped = ScopeResult {
        mode: "staged".into(),
        changed_files: vec!["src/lib.rs".into()],
        components,
        unmatched_files: Vec::new(),
    };
    let check_plan = super::plan::VerificationPlan::build(&project, &scoped, "full", None)
        .expect("plan should build");
    assert!(
        check_plan
            .nodes
            .iter()
            .any(|node| node.step.is_some_and(|step| step.id == step_id)),
        "fixture step must be selected in verification plan"
    );

    // Valid waiver passes plan validation across all scope matching modes.
    for scope_val in [
        None,
        Some("all"),
        Some("staged"),
        Some("core"),
        Some("src/lib.rs"),
    ] {
        project.config.policy.waivers = vec![make_waiver(
            &step_id, scope_val, "alice", "bob", future, false,
        )];
        let plan = super::plan::VerificationPlan::build(&project, &scoped, "full", None)
            .expect("plan should build");
        super::waiver::validate_plan_waivers(&project, &plan, &scoped)
            .expect("valid waiver should pass");
    }

    // Revoked, scope-mismatched, self-approved, and expired waivers fail closed.
    let rejection_cases = [
        (
            make_waiver(&step_id, None, "alice", "bob", future, true),
            "is revoked",
        ),
        (
            make_waiver(&step_id, Some("other-scope"), "alice", "bob", future, false),
            "outside the selected scope",
        ),
        (
            make_waiver(&step_id, None, "alice", "alice", future, false),
            "may not be self-approved",
        ),
        (
            make_waiver(&step_id, None, "alice", "bob", past, false),
            "has expired",
        ),
    ];
    for (waiver_cfg, expected_msg) in rejection_cases {
        project.config.policy.waivers = vec![waiver_cfg];
        let plan = super::plan::VerificationPlan::build(&project, &scoped, "full", None)
            .expect("plan should build");
        let err = super::waiver::validate_plan_waivers(&project, &plan, &scoped)
            .expect_err("invalid waiver must fail closed");
        assert!(
            err.to_string().contains(expected_msg),
            "unexpected error: {err}"
        );
    }

    // apply(): already passed and cancelled results are never waived.
    project.config.policy.waivers =
        vec![make_waiver(&step_id, None, "alice", "bob", future, false)];
    let mut passed = failed_result();
    passed.passed = true;
    super::waiver::apply(&project, &step_id, &scoped, &mut passed);
    assert!(!passed.waived);

    let mut cancelled = failed_result();
    cancelled.cancelled = true;
    super::waiver::apply(&project, &step_id, &scoped, &mut cancelled);
    assert!(!cancelled.waived);

    // apply(): unparseable expiry, expired, and self-approved waivers do not apply.
    for waiver_cfg in [
        make_waiver(&step_id, None, "alice", "bob", "not-a-timestamp", false),
        make_waiver(&step_id, None, "alice", "bob", past, false),
        make_waiver(&step_id, None, "alice", "alice", future, false),
        make_waiver(&step_id, Some("other"), "alice", "bob", future, false),
    ] {
        project.config.policy.waivers = vec![waiver_cfg];
        let mut res = failed_result();
        super::waiver::apply(&project, &step_id, &scoped, &mut res);
        assert!(!res.waived);
        assert!(!res.passed);
    }

    // apply(): valid waiver waives failed step and attaches WaiverEvidence.
    project.config.policy.waivers = vec![make_waiver(
        &step_id,
        Some("src/lib.rs"),
        "alice",
        "bob",
        future,
        false,
    )];
    let mut waived = failed_result();
    super::waiver::apply(&project, &step_id, &scoped, &mut waived);
    assert!(waived.passed);
    assert!(waived.waived);
    assert_eq!(
        waived.waiver.as_ref().map(|w| w.id.as_str()),
        Some("waiver-1")
    );
    assert!(waived
        .detail
        .as_deref()
        .unwrap_or_default()
        .contains("waived by waiver-1"));

    // Built-in gates may never be waived (both plan validation and runtime apply fail closed).
    for builtin_id in ["builtin.secret-scan", "builtin.architecture-audit"] {
        project.config.policy.waivers =
            vec![make_waiver(builtin_id, None, "alice", "bob", future, false)];
        let plan = super::plan::VerificationPlan::build(&project, &scoped, "full", None)
            .expect("plan should build");
        let err = super::waiver::validate_plan_waivers(&project, &plan, &scoped)
            .expect_err("built-in gate waiver must fail closed");
        assert!(
            err.to_string().contains("may not be waived"),
            "unexpected error for {builtin_id}: {err}"
        );
        let mut builtin_fail = failed_result();
        super::waiver::apply(&project, builtin_id, &scoped, &mut builtin_fail);
        assert!(!builtin_fail.waived);
        assert!(!builtin_fail.passed);
    }

    // Multiple waivers targeting the same step fail closed (ambiguous multi-waiver policy).
    let mut second_waiver = make_waiver(&step_id, None, "alice", "bob", future, false);
    second_waiver.id = "waiver-2".into();
    project.config.policy.waivers = vec![
        make_waiver(&step_id, None, "alice", "bob", future, false),
        second_waiver,
    ];
    let plan = super::plan::VerificationPlan::build(&project, &scoped, "full", None)
        .expect("plan should build");
    let err = super::waiver::validate_plan_waivers(&project, &plan, &scoped)
        .expect_err("multiple waivers for one step must fail closed");
    assert!(
        err.to_string().contains("at most one waiver per step"),
        "unexpected multi-waiver error: {err}"
    );
    let mut multi_fail = failed_result();
    super::waiver::apply(&project, &step_id, &scoped, &mut multi_fail);
    assert!(!multi_fail.waived);
    assert!(!multi_fail.passed);
}

#[test]
fn authoritative_verdict_facts_cover_late_cancel_mixed_fail_cancel_quality_and_missing_steps() {
    let make_step = |passed: bool, waived: bool, cancelled: bool| crate::process::TaskResult {
        step_id: Some("s1".into()),
        invocation_id: Some("inv-1".into()),
        attempt: Some(1),
        started_at: None,
        finished_at: None,
        label: "step".into(),
        passed,
        timed_out: false,
        cancelled,
        duration_ms: 1,
        log: String::new(),
        detail: None,
        failure_code: None,
        attempts: Vec::new(),
        flaky: false,
        retry_class: None,
        parser: None,
        waived,
        waiver: None,
        runner: None,
        cache: None,
    };

    // Normal PASS.
    let pass_step = make_step(true, false, false);
    let facts = freeze_verdict_facts(
        1,
        std::slice::from_ref(&pass_step),
        &[],
        false,
        false,
        false,
        false,
        None,
    );
    assert_eq!(
        gate_verdict_label(&gatehouse_verified_kernels::verdict::decide_gate_verdict(
            true,
            facts.all_required_satisfied,
            facts.any_waived,
            facts.any_cancelled
        )),
        "PASS"
    );

    // Late cancellation after last step passed: zero cancelled steps, global_cancelled=true -> CANCELLED (E=true), FAIL (E=false).
    let late_cancel = freeze_verdict_facts(
        1,
        std::slice::from_ref(&pass_step),
        &[],
        false,
        true,
        false,
        false,
        None,
    );
    assert!(late_cancel.any_cancelled && !late_cancel.all_required_satisfied);
    assert_eq!(
        gate_verdict_label(&gatehouse_verified_kernels::verdict::decide_gate_verdict(
            true,
            late_cancel.all_required_satisfied,
            late_cancel.any_waived,
            late_cancel.any_cancelled
        )),
        "CANCELLED"
    );
    assert_eq!(
        gate_verdict_label(&gatehouse_verified_kernels::verdict::decide_gate_verdict(
            false,
            late_cancel.all_required_satisfied,
            late_cancel.any_waived,
            late_cancel.any_cancelled
        )),
        "FAIL"
    );

    // Skipped step with wording mentioning "cancelled" (but cancelled=false) stays FAIL.
    let failed_step = make_step(false, false, false);
    let misleading_skip = SkippedStep {
        id: "s2".into(),
        label: "dep".into(),
        reason: "blocked by failed step mentioning cancelled".into(),
        cancelled: false,
    };
    let not_cancelled = freeze_verdict_facts(
        2,
        std::slice::from_ref(&failed_step),
        std::slice::from_ref(&misleading_skip),
        false,
        false,
        false,
        false,
        None,
    );
    assert!(!not_cancelled.any_cancelled && !not_cancelled.all_required_satisfied);
    assert_eq!(
        gate_verdict_label(&gatehouse_verified_kernels::verdict::decide_gate_verdict(
            true,
            not_cancelled.all_required_satisfied,
            not_cancelled.any_waived,
            not_cancelled.any_cancelled
        )),
        "FAIL"
    );

    // Missing step, scheduler error, cleanup error, quality blocked all prevent satisfaction.
    let missing_step = freeze_verdict_facts(
        2,
        std::slice::from_ref(&pass_step),
        &[],
        false,
        false,
        false,
        false,
        None,
    );
    assert!(!missing_step.all_required_satisfied);
    let sched_err = freeze_verdict_facts(
        1,
        std::slice::from_ref(&pass_step),
        &[],
        false,
        false,
        true,
        false,
        None,
    );
    assert!(!sched_err.all_required_satisfied);
    let cleanup_err = freeze_verdict_facts(
        1,
        std::slice::from_ref(&pass_step),
        &[],
        false,
        false,
        false,
        true,
        None,
    );
    assert!(!cleanup_err.all_required_satisfied);

    let blocked_quality = quality::QualityResult {
        schema: "quality-verification/v1",
        status: "blocked",
        phase: "complete",
        error: Some("threshold failed".into()),
        selection: serde_json::Value::Null,
        inputs: serde_json::Value::Null,
        evidence: serde_json::Value::Null,
        baseline: serde_json::Value::Null,
        project_report: serde_json::Value::Null,
        project_report_path: None,
        output: None,
        formats: Default::default(),
        evaluation_time: None,
        participation: serde_json::json!({"profile": "full"}),
        full_quality_status: "blocked",
        producers: serde_json::Value::Null,
        runtime: serde_json::Value::Null,
    };
    let qual_block = freeze_verdict_facts(
        1,
        std::slice::from_ref(&pass_step),
        &[],
        false,
        false,
        false,
        false,
        Some(&blocked_quality),
    );
    assert!(!qual_block.all_required_satisfied && !qual_block.any_cancelled);
}

#[cfg(unix)]
#[test]
fn waived_execution_publishes_consistent_waived_json_md_html_and_junit() {
    let (workspace, mut project) = generic_project("verify-waived-e2e");
    let templates = workspace.root.join("templates");
    fs::create_dir_all(&templates).unwrap();
    fs::write(
        templates.join("verification.html"),
        include_str!("../../templates/verification.html"),
    )
    .unwrap();
    project.config.report_templates.root = Some("templates".into());
    project.config.report_templates.template = Some("templates/verification.html".into());
    project.config.report_templates.junit = Some("junit.xml".into());

    let step_id = project.config.steps[0].id.clone();
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec!["-c".into(), "echo failing-waived; exit 1".into()];
    project.config.steps[0].profiles.insert("full".into());
    project.config.steps.truncate(1);
    project.config.policy.waivers = vec![crate::config::WaiverConfig {
        id: "w-e2e-1".into(),
        step: step_id,
        reason: "known flake".into(),
        risk: "known flake".into(),
        owner: "alice".into(),
        approved_by: "bob".into(),
        created_at: "2026-01-01T00:00:00Z".into(),
        expires_at: "2099-01-01T00:00:00Z".into(),
        compensating_control: "manual verification".into(),
        scope: None,
        revoked: false,
    }];

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("waived execution should succeed");
    assert!(report.passed);
    let inv_root = PathBuf::from(&report.report_directory);
    verify_manifest_at(&inv_root).expect("waived invocation manifest must verify");

    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(inv_root.join("test_result.json")).unwrap()).unwrap();
    assert_eq!(json["status"], "WAIVED");
    assert_eq!(json["passed"], true);
    assert_eq!(json["evidence_complete"], true);

    let md = fs::read_to_string(inv_root.join("test_result.md")).unwrap();
    assert!(md.contains("- WAIVED:"), "{md}");
    assert!(md.contains("TEST_SUMMARY: WAIVED"), "{md}");

    let html = fs::read_to_string(inv_root.join("test_result.html")).unwrap();
    assert!(html.contains("<dd>WAIVED</dd>"), "{html}");
    assert!(html.contains("data-status=\"WAIVED\""), "{html}");

    let junit = fs::read_to_string(inv_root.join("junit.xml")).unwrap();
    assert!(junit.contains("status=\"WAIVED\""), "{junit}");
    assert!(
        junit.contains("<skipped type=\"WAIVED\" message=\"WAIVED\"/>"),
        "{junit}"
    );
}

#[test]
fn missing_parser_reference_fails_closed_with_step_and_parser_identity() {
    let (_workspace, mut project) = generic_project("verify-missing-parser");
    project.config.steps[0].parser = Some("nonexistent-parser".into());
    let services = std::sync::Mutex::new(crate::service::ServiceManager::new(&project));
    let err = super::steps::run_configured_step(&project, &project.config.steps[0], &services)
        .expect_err("missing parser must fail explicitly");
    let msg = format!("{err:#}");
    assert!(msg.contains(&project.config.steps[0].id), "{msg}");
    assert!(msg.contains("nonexistent-parser"), "{msg}");
}

#[cfg(unix)]
#[test]
fn step_evaluation_wires_kernel_for_timeout_cancel_parser_and_flaky_retry() {
    // Direct evaluate_result wiring: timeout + cancel concurrent -> Cancelled takes precedence.
    let raw = crate::process::TaskResult {
        step_id: Some("s".into()),
        invocation_id: None,
        attempt: Some(1),
        started_at: None,
        finished_at: None,
        label: "s".into(),
        passed: false,
        timed_out: true,
        cancelled: true,
        duration_ms: 10,
        log: String::new(),
        detail: Some("cancelled".into()),
        failure_code: Some(FailureCode::StepCancelled),
        attempts: Vec::new(),
        flaky: false,
        retry_class: None,
        parser: None,
        waived: false,
        waiver: None,
        runner: None,
        cache: None,
    };
    let evaluated = super::steps::evaluate_result(raw, None).unwrap();
    assert!(!evaluated.passed && evaluated.cancelled);

    // Retry failing once then passing on attempt 2 sets flaky=true and records attempts.
    let (workspace, mut project) = generic_project("verify-retry-flaky");
    let marker = workspace.root.join("retry-once.flag");
    let step_id = project.config.steps[0].id.clone();
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec![
        "-c".into(),
        format!(
            "if [ -f '{}' ]; then echo 'passed: 3'; exit 0; else touch '{}'; exit 1; fi",
            marker.display(),
            marker.display()
        ),
    ];
    project.config.steps[0].parser = Some("exact3".into());
    project.config.parsers.insert(
        "exact3".into(),
        ParserConfig::Regex {
            patterns: vec![r"passed:\s*([0-9]+)".into()],
            capture: 1,
            minimum: 3,
        },
    );
    project.config.execution.retries.insert(
        step_id.clone(),
        serde_json::from_value(serde_json::json!({
            "max_attempts": 2,
            "backoff_ms": 0,
            "retryable": [crate::failure::RetryClass::Exit],
        }))
        .unwrap(),
    );
    project.config.steps[0].profiles.insert("full".into());
    project.config.steps.truncate(1);

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("retry flaky step should pass on attempt 2");
    assert!(report.passed);
    let step = report
        .steps
        .iter()
        .find(|s| s.step_id.as_deref() == Some(step_id.as_str()))
        .expect("configured step present");
    assert!(step.passed && step.flaky);
    assert_eq!(step.attempts.len(), 2);
    assert_eq!(
        step.parser
            .as_ref()
            .map(|p| (p.observed, p.minimum, p.complete)),
        Some((3, 3, true))
    );
}

#[test]
fn mixed_fail_and_cancel_preserves_step_cancellation_without_outer_flags() {
    let make_step = |id: &str, passed: bool, cancelled: bool| crate::process::TaskResult {
        step_id: Some(id.into()),
        invocation_id: Some("inv-mixed".into()),
        attempt: Some(1),
        started_at: None,
        finished_at: None,
        label: id.into(),
        passed,
        timed_out: false,
        cancelled,
        duration_ms: 1,
        log: String::new(),
        detail: None,
        failure_code: None,
        attempts: Vec::new(),
        flaky: false,
        retry_class: None,
        parser: None,
        waived: false,
        waiver: None,
        runner: None,
        cache: None,
    };

    let failed_step = make_step("step.fail", false, false);
    let cancelled_step = make_step("step.cancel", false, true);
    // Both outer cancellation flags (scheduler_cancelled and global_cancelled) are false so
    // cancellation MUST be preserved purely from step.cancelled in either step order.
    for pair in [
        vec![failed_step.clone(), cancelled_step.clone()],
        vec![cancelled_step.clone(), failed_step.clone()],
    ] {
        let mixed = freeze_verdict_facts(2, &pair, &[], false, false, false, false, None);
        assert!(mixed.any_cancelled && !mixed.all_required_satisfied);
        assert_eq!(
            gate_verdict_label(&gatehouse_verified_kernels::verdict::decide_gate_verdict(
                true,
                mixed.all_required_satisfied,
                mixed.any_waived,
                mixed.any_cancelled
            )),
            "CANCELLED"
        );
        assert_eq!(
            gate_verdict_label(&gatehouse_verified_kernels::verdict::decide_gate_verdict(
                false,
                mixed.all_required_satisfied,
                mixed.any_waived,
                mixed.any_cancelled
            )),
            "FAIL"
        );
    }
}

#[cfg(unix)]
#[test]
fn production_verify_run_reads_late_global_cancellation_after_passing_steps() {
    const CHILD_ENV: &str = "HARNESS_GATE_IN_PROCESS_LATE_CANCEL_TEST";
    if std::env::var_os(CHILD_ENV).is_none() {
        let exe = std::env::current_exe().expect("current test binary");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("verify::tests::production_verify_run_reads_late_global_cancellation_after_passing_steps")
            .arg("--nocapture")
            .env(CHILD_ENV, "1")
            .output()
            .expect("spawn isolated late-cancel test child");
        assert!(
            output.status.success(),
            "isolated late-cancel child failed (status={}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    crate::process::install_signal_handlers();
    let (_dir, project) = crate::config::quality::collectors::tests::late_cancel_workflow_project();
    let err = run(&project, ScopeResult::all(&project), "full", false)
        .expect_err("late global cancellation after passing steps must return Cancelled");
    assert!(
        matches!(err, VerifyError::Cancelled),
        "expected VerifyError::Cancelled, got: {err:?}"
    );

    let invocations_dir = project.reports.join("invocations");
    let inv_root = fs::read_dir(&invocations_dir)
        .expect("list invocations")
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .find(|path| path.is_dir())
        .expect("published invocation directory");
    verify_manifest_at(&inv_root).expect("late cancel invocation manifest must verify");

    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(inv_root.join("test_result.json")).unwrap()).unwrap();
    assert_eq!(json["status"], "CANCELLED");
    assert_eq!(json["passed"], false);
    assert_eq!(json["evidence_complete"], true);
    let steps = json["steps"].as_array().unwrap();
    assert!(!steps.is_empty());
    assert!(
        steps.iter().all(|step| step["status"] == "PASS"),
        "all execution steps passed before late cancellation: {json}"
    );
    let md = fs::read_to_string(inv_root.join("test_result.md")).unwrap();
    assert!(md.contains("TEST_SUMMARY: CANCELLED"), "{md}");
    assert!(md.contains("- PASS: Configured execution check"), "{md}");
}

#[cfg(unix)]
#[test]
fn regex_parse_failure_redacts_captured_value_across_detail_reports_and_terminal() {
    let (workspace, mut project) = generic_project("verify-parser-no-secret-leak");
    let templates = workspace.root.join("templates");
    fs::create_dir_all(&templates).unwrap();
    fs::write(
        templates.join("verification.html"),
        include_str!("../../templates/verification.html"),
    )
    .unwrap();
    project.config.report_templates.root = Some("templates".into());
    project.config.report_templates.template = Some("templates/verification.html".into());
    project.config.report_templates.junit = Some("junit.xml".into());

    let step_id = project.config.steps[0].id.clone();
    project.config.steps[0].program = "sh".into();
    project.config.steps[0].args = vec![
        "-c".into(),
        "printf 'password=fixture-marker\\n'; exit 0".into(),
    ];
    project.config.steps[0].profiles.insert("full".into());
    project.config.steps[0].parser = Some("secret-capture".into());
    project.config.steps.truncate(1);
    project.config.parsers.insert(
        "secret-capture".into(),
        ParserConfig::Regex {
            patterns: vec![r"password=(\S+)".into()],
            capture: 1,
            minimum: 1,
        },
    );

    let report = run(&project, ScopeResult::all(&project), "full", false)
        .expect("parse failure publishes failed report");
    assert!(!report.passed);
    let step = report
        .steps
        .iter()
        .find(|candidate| candidate.step_id.as_deref() == Some(step_id.as_str()))
        .expect("configured step");
    assert!(!step.passed);
    assert_eq!(step.failure_code, Some(FailureCode::ResultParseFailure));
    assert_eq!(
        step.parser.as_ref().map(|parser| parser.complete),
        Some(false)
    );
    let detail = step.detail.as_deref().unwrap_or("");
    assert!(detail.contains("capture group 1"), "{detail}");
    assert!(!detail.contains("fixture-marker"), "{detail}");

    let terminal_msg = super::terminal::step_message(step).expect("terminal message");
    assert!(
        terminal_msg.contains("RESULT_PARSE_FAILURE"),
        "{terminal_msg}"
    );
    assert!(!terminal_msg.contains("fixture-marker"), "{terminal_msg}");

    let inv_root = PathBuf::from(&report.report_directory);
    verify_manifest_at(&inv_root).expect("failed parse invocation manifest must verify");
    for file in [
        "test_result.json",
        "test_result.md",
        "test_result.html",
        "junit.xml",
    ] {
        let content = fs::read_to_string(inv_root.join(file)).unwrap();
        assert!(
            !content.contains("fixture-marker"),
            "{file} leaked captured value: {content}"
        );
    }
}
