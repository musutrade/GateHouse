use super::output::print_scope;
use crate::cli::{Commands, CompatAction, ConfigAction, ConfigFormat};
use crate::error::CliError;
use crate::project::InputMode;
use crate::project::Project;
use crate::scope::ScopeMode;
use crate::ui;
use anyhow::Context;

pub(super) fn run(project: &Project, command: Commands) -> Result<bool, CliError> {
    match command {
        Commands::Quality { .. } => {
            unreachable!("generic evaluation is handled before project discovery")
        }
        Commands::PodmanCapture(_) | Commands::Adapter { .. } => {
            unreachable!("adapter execution is handled before project discovery")
        }
        Commands::Compat {
            action:
                CompatAction::Run {
                    input,
                    output,
                    old_result,
                },
        } => run_compat(project, &input, &output, old_result.as_deref()),
        Commands::Compat { .. } => {
            unreachable!("compatibility maintenance actions handled before project discovery")
        }
        Commands::Doctor { json, strict } => run_doctor(project, json, strict),
        Commands::Cleanup { dry_run, json } => run_cleanup(project, dry_run, json),
        Commands::LifecycleCleanup {
            service,
            fence,
            lease_invocation,
        } => {
            let authorization =
                crate::service::cleanup_lifecycle(project, &service, fence, &lease_invocation)?;
            println!("Lifecycle service released; operator authorization {authorization}");
            Ok(true)
        }
        Commands::Scope {
            scope: args,
            json,
            benchmark_repeat,
        } => run_scope(project, args.mode(), json, benchmark_repeat),
        Commands::Secrets { staged, json } => run_secrets(project, staged, json),
        Commands::Audit { json } => run_audit(project, json),
        Commands::Verify {
            snapshot,
            snapshot_source,
            snapshot_destination,
            scope: args,
            components,
            profile,
            plan: _,
            json,
            failure_tail_lines,
        } => run_verify_snapshot(
            project,
            snapshot,
            snapshot_source,
            snapshot_destination,
            args.mode(),
            components,
            profile,
            crate::verify::ExecutionOptions {
                json,
                failure_tail_lines,
            },
        ),
        Commands::Hook {
            json,
            failure_tail_lines,
        } => run_hook(
            project,
            crate::verify::ExecutionOptions {
                json,
                failure_tail_lines,
            },
        ),
        Commands::ParseLogs { input, output } => {
            crate::audit::parse_logs(&input, &output)?;
            println!("Error context: {}", output.display());
            Ok(true)
        }
        Commands::Config { action } => run_config(project, action),
        Commands::Step {
            id,
            json,
            failure_tail_lines,
        } => run_step(
            project,
            &id,
            crate::verify::ExecutionOptions {
                json,
                failure_tail_lines,
            },
        ),
        Commands::Init { .. }
        | Commands::Presets
        | Commands::Schema { .. }
        | Commands::Plugins { .. }
        | Commands::ReportVerify { .. }
        | Commands::ReportDashboard { .. }
        | Commands::ReportHistory { .. }
        | Commands::ReportExport { .. } => {
            unreachable!("handled before project discovery")
        }
        Commands::Explain { .. } | Commands::Findings { .. } | Commands::CacheClear { .. } => {
            unreachable!("handled before project discovery")
        }
    }
}

fn run_compat(
    project: &Project,
    input: &std::path::Path,
    output: &std::path::Path,
    old_result: Option<&std::path::Path>,
) -> Result<bool, CliError> {
    let response = crate::compat::run(project, input, output, old_result)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&response).map_err(anyhow::Error::from)?
    );
    Ok(response.status == "PASS"
        && response
            .comparison
            .as_ref()
            .is_none_or(|result| result.equivalent))
}

fn run_doctor(project: &Project, json: bool, strict: bool) -> Result<bool, CliError> {
    let report = crate::doctor::run(project)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(anyhow::Error::from)?
        );
    } else {
        report.print();
    }
    Ok(report.failures == 0 && (!strict || report.warnings == 0))
}

fn run_cleanup(project: &Project, dry_run: bool, json: bool) -> Result<bool, CliError> {
    let report = crate::service::cleanup_resources(project, dry_run)?;
    crate::utils::fs::confined_write_json(
        &project.reports,
        std::path::Path::new("cleanup.json"),
        &report,
        true,
    )
    .context("write cleanup evidence")?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(anyhow::Error::from)?
        );
    } else {
        println!(
            "Cleanup {}: scanned {}, active {}, stale {}, reclaimed {}",
            if dry_run { "(dry-run)" } else { "complete" },
            report.scanned,
            report.active,
            report.stale,
            report.reclaimed
        );
        for resource in &report.resources {
            println!(
                "  {:<12} {:<24} {}",
                resource.action, resource.resource_id, resource.lease_file
            );
        }
        for failure in &report.failures {
            eprintln!("  cleanup failure: {failure}");
        }
    }
    Ok(report.failures.is_empty())
}

fn run_scope(
    project: &Project,
    mode: ScopeMode,
    json: bool,
    benchmark_repeat: usize,
) -> Result<bool, CliError> {
    let staged;
    let project = if matches!(mode, ScopeMode::Staged) {
        staged = project.staged_plan_snapshot()?;
        &staged
    } else {
        project
    };
    if benchmark_repeat > 0 {
        let benchmark = crate::scope::benchmark(project, &mode, benchmark_repeat)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&benchmark).map_err(anyhow::Error::from)?
        );
        return Ok(true);
    }
    let result = crate::scope::detect(project, &mode)?;
    result.write_reports(project)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).map_err(anyhow::Error::from)?
        );
    } else {
        print_scope(&result);
    }
    Ok(true)
}

fn run_secrets(project: &Project, staged: bool, json: bool) -> Result<bool, CliError> {
    let mode = if staged {
        crate::secrets::SecretMode::Staged
    } else {
        crate::secrets::SecretMode::WorkingTree
    };
    let outcome = crate::secrets::scan_detailed(project, mode)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "passed": outcome.findings.is_empty(),
                "findings": outcome.findings,
                "details": outcome.details,
                "details_truncated": outcome.details_truncated,
            }))
            .map_err(anyhow::Error::from)?
        );
    } else if outcome.findings.is_empty() {
        println!("{}", ui::pass("Secret scan passed"));
    } else {
        eprintln!(
            "{}",
            crate::failure::render_terminal(
                crate::failure::FailureCode::SecretScanFailure,
                "secret scan",
                Some(&format!(
                    "Blocking findings in {} file(s)",
                    outcome.findings.len()
                )),
                Some(&project.reports.join("secret_scan.json").to_string_lossy()),
            )
        );
        for file in &outcome.findings {
            eprintln!("  {file}");
        }
        eprintln!("Remove and revoke each credential before continuing.");
    }
    Ok(outcome.findings.is_empty())
}

fn run_audit(project: &Project, json: bool) -> Result<bool, CliError> {
    let outcome = crate::audit::run(
        &project.execution_root,
        &project.audit_config,
        &project.reports,
        json,
    )?;
    if !json {
        let summary = format!(
            "Audit: {} violation(s), {} blocker(s), {} error(s), {} warning(s)",
            outcome.total_violations,
            outcome.blocker_count,
            outcome.error_count,
            outcome.warning_count
        );
        println!(
            "{}",
            if outcome.total_violations == 0 {
                ui::pass(&summary)
            } else {
                ui::failure(&summary)
            }
        );
        println!("Report: {}", outcome.report_file.display());
        if outcome.total_violations != 0 {
            eprintln!(
                "{}",
                crate::failure::render_terminal(
                    crate::failure::FailureCode::ArchitectureAuditFailure,
                    "architecture audit",
                    Some(&summary),
                    Some(&outcome.report_file.to_string_lossy()),
                )
            );
        }
    }
    Ok(outcome.total_violations == 0)
}

#[allow(clippy::too_many_arguments)]
fn run_verify_snapshot(
    project: &Project,
    snapshot: bool,
    snapshot_source: Option<crate::cli::SnapshotSource>,
    snapshot_destination: Option<std::path::PathBuf>,
    mode: ScopeMode,
    components: Vec<String>,
    profile: Option<String>,
    options: crate::verify::ExecutionOptions,
) -> Result<bool, CliError> {
    let snapshot_project;
    let project = if snapshot {
        let prepared = match snapshot_source.unwrap_or(crate::cli::SnapshotSource::Directory) {
            crate::cli::SnapshotSource::Directory => {
                project.directory_snapshot(snapshot_destination.as_deref())
            }
            crate::cli::SnapshotSource::Index => Ok(project.clone()),
        };
        snapshot_project = match prepared {
            Ok(p) => p,
            Err(error) => {
                return handle_pre_invocation_error(
                    crate::verify::SummaryCommand::Verify,
                    profile,
                    Some("directory".into()),
                    options,
                    error.into(),
                );
            }
        };
        &snapshot_project
    } else {
        project
    };
    run_verify(project, mode, components, profile, options)
}

fn run_verify(
    project: &Project,
    mode: ScopeMode,
    components: Vec<String>,
    profile: Option<String>,
    options: crate::verify::ExecutionOptions,
) -> Result<bool, CliError> {
    let profile_name = profile.unwrap_or_else(|| project.config.project.default_profile.clone());
    let execution_project = match build_verify_project(project, &mode) {
        Ok(project) => project,
        Err(error) => {
            return handle_pre_invocation_error(
                crate::verify::SummaryCommand::Verify,
                Some(profile_name),
                None,
                options,
                error,
            );
        }
    };
    let input_mode = execution_project.input().mode.as_str().to_string();
    let selected = match crate::verify::select_scope(&execution_project, &mode, &components, false)
    {
        Ok(scope) => scope,
        Err(error) => {
            return handle_pre_invocation_error(
                crate::verify::SummaryCommand::Verify,
                Some(profile_name),
                Some(input_mode),
                options,
                error,
            );
        }
    };
    if options == crate::verify::ExecutionOptions::default() {
        return Ok(crate::verify::run(
            &execution_project,
            selected,
            &profile_name,
            matches!(mode, ScopeMode::Staged),
        )?
        .passed);
    }
    let outcome = crate::verify::run_with_options(
        &execution_project,
        selected,
        &profile_name,
        matches!(mode, ScopeMode::Staged),
        options,
    );
    finish_execution(
        crate::verify::SummaryCommand::Verify,
        &execution_project,
        Some(profile_name),
        Some(input_mode),
        outcome,
        options,
    )
}

fn build_verify_project(project: &Project, mode: &ScopeMode) -> Result<Project, CliError> {
    Ok(match mode {
        ScopeMode::Staged => project.staged_snapshot()?,
        ScopeMode::Base(_) => project.clone().with_input_mode(InputMode::Base),
        ScopeMode::All if project.input().content.is_some() => project.clone(),
        ScopeMode::All => project.clone().with_input_mode(InputMode::All),
        ScopeMode::WorkingTree => project.clone(),
    })
}

fn run_hook(project: &Project, options: crate::verify::ExecutionOptions) -> Result<bool, CliError> {
    let profile_name = project.config.project.hook_profile.clone();
    let execution_project = match project.staged_snapshot() {
        Ok(project) => project,
        Err(error) => {
            return handle_pre_invocation_error(
                crate::verify::SummaryCommand::Hook,
                Some(profile_name),
                Some("staged".into()),
                options,
                error.into(),
            );
        }
    };
    let selected = match crate::scope::detect(&execution_project, &ScopeMode::Staged) {
        Ok(scope) => scope,
        Err(error) => {
            return handle_pre_invocation_error(
                crate::verify::SummaryCommand::Hook,
                Some(profile_name),
                Some("staged".into()),
                options,
                error.into(),
            );
        }
    };
    let outcome =
        crate::verify::run_with_options(&execution_project, selected, &profile_name, true, options);
    finish_execution(
        crate::verify::SummaryCommand::Hook,
        &execution_project,
        Some(profile_name),
        Some("staged".into()),
        outcome,
        options,
    )
}

fn run_step(
    project: &Project,
    id: &str,
    options: crate::verify::ExecutionOptions,
) -> Result<bool, CliError> {
    if options == crate::verify::ExecutionOptions::default() {
        return Ok(crate::verify::run_step(project, id)?.passed);
    }
    let outcome = crate::verify::run_step_with_options(project, id, options);
    finish_execution(
        crate::verify::SummaryCommand::Step,
        project,
        Some(format!("step:{id}")),
        Some(project.input().mode.as_str().to_string()),
        outcome,
        options,
    )
}

fn handle_pre_invocation_error(
    command: crate::verify::SummaryCommand,
    profile: Option<String>,
    input_mode: Option<String>,
    options: crate::verify::ExecutionOptions,
    error: CliError,
) -> Result<bool, CliError> {
    if !options.json {
        return Err(error);
    }
    let summary = crate::verify::pre_invocation_summary(command, profile, input_mode, &error);
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(anyhow::Error::from)?
    );
    Ok(false)
}

fn finish_execution(
    command: crate::verify::SummaryCommand,
    project: &Project,
    profile_hint: Option<String>,
    input_mode_hint: Option<String>,
    outcome: crate::verify::ExecutionOutcome,
    options: crate::verify::ExecutionOptions,
) -> Result<bool, CliError> {
    if !options.json {
        if let Some(error) = outcome.error {
            return Err(error.into());
        }
        return Ok(outcome.report.is_some_and(|report| report.passed));
    }
    let command_error = outcome
        .error
        .as_ref()
        .map(|error| crate::verify::CommandErrorSummary {
            code: crate::error::CodedError::code(error).to_string(),
            message: crate::utils::redaction::redact_text(&error.to_string()),
        });
    let summary = crate::verify::build_execution_summary(
        command,
        Some(project),
        outcome.report.as_ref(),
        outcome.invocation_id.as_deref(),
        outcome.invocation_state,
        profile_hint,
        input_mode_hint,
        command_error,
        options.failure_tail_lines,
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(anyhow::Error::from)?
    );
    Ok(summary.passed)
}

fn run_config(project: &Project, action: ConfigAction) -> Result<bool, CliError> {
    project
        .config
        .validate_impact_inputs(&project.execution_root)?;
    crate::plugins::check(&project.execution_root, &project.plugins)?;
    let quality_config = crate::config::quality::QualityConfig::load_optional(
        &project.execution_root,
        &project.config,
    )?;
    match action {
        ConfigAction::Check {
            format: ConfigFormat::Human,
        } => {
            println!("Configuration valid: {}", project.config_path.display());
            println!("Schema version: {}", project.config.version);
            println!(
                "Components: {}",
                project
                    .config
                    .components()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!(
                "Profiles: {}",
                project
                    .config
                    .steps
                    .iter()
                    .flat_map(|step| step.profiles.iter().cloned())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!("Verification steps: {}", project.config.steps.len());
            if quality_config.is_some() {
                println!("Quality configuration valid: .harness-gate/quality.toml (v1)");
            }
            Ok(true)
        }
        ConfigAction::Check {
            format: ConfigFormat::Json,
        } => {
            let report = project.config.diagnostics_report();
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(anyhow::Error::from)?
            );
            Ok(report.valid)
        }
        ConfigAction::Print { resolved, quality } => {
            if quality {
                let config =
                    quality_config.context("quality.toml is absent; quality is not enabled")?;
                if resolved {
                    println!(
                        "{}",
                        toml::to_string_pretty(&config).map_err(anyhow::Error::from)?
                    );
                } else {
                    let path = crate::project::resolve_repo_path(
                        &project.execution_root,
                        std::path::Path::new(crate::config::quality::QUALITY_CONFIG_PATH),
                        "quality configuration",
                        true,
                    )?;
                    print!(
                        "{}",
                        std::fs::read_to_string(path).context("read quality.toml")?
                    );
                }
            } else if resolved {
                println!(
                    "{}",
                    toml::to_string_pretty(&project.config).map_err(anyhow::Error::from)?
                );
            } else {
                print!(
                    "{}",
                    std::fs::read_to_string(&project.config_path).with_context(|| format!(
                        "read workflow config {}",
                        project.config_path.display()
                    ))?
                );
            }
            Ok(true)
        }
        ConfigAction::Migrate { .. }
        | ConfigAction::Import { .. }
        | ConfigAction::Suggest { .. } => {
            unreachable!("handled before project discovery")
        }
    }
}
