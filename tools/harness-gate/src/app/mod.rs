mod agent_guidance;
mod commands;
mod diagnose;
mod mcp;
mod output;
mod plan;
pub(crate) mod quality;

use crate::cli::{
    AdapterAction, Cli, Commands, CompatAction, ConfigAction, ConfigFormat, SchemaAction,
};
use crate::error::CliError;
use crate::project::Project;
use anyhow::Context;
use clap::Parser;
use std::collections::BTreeSet;
use std::fs;

pub(crate) fn run() -> Result<bool, CliError> {
    run_cli(Cli::parse())
}

fn run_report(command: &Commands) -> Result<bool, CliError> {
    match command {
        Commands::ReportVerify { input } => {
            let result = crate::report_history::verify_saved(input)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&result).map_err(anyhow::Error::from)?
            );
            Ok(true)
        }
        Commands::ReportDashboard {
            input,
            output,
            selection,
            query,
        } => crate::report_history::dashboard(input, output, selection, query).map_err(Into::into),
        Commands::ReportExport {
            input,
            output,
            commit,
        } => crate::report_history::export_html(input, output, commit).map_err(Into::into),
        Commands::ReportHistory {
            input,
            output,
            policy,
            subject,
            metric,
            query,
        } => crate::report_history::run_query(input, output, policy, subject, metric, query)
            .map_err(Into::into),

        _ => unreachable!("only report commands are dispatched here"),
    }
}

pub(crate) fn run_cli(cli: Cli) -> Result<bool, CliError> {
    crate::ui::configure(cli.color);
    if let Some(result) = run_standalone_report_or_explain(&cli) {
        return result;
    }
    if let Some(result) = run_standalone_tools(&cli) {
        return result;
    }
    if let Some(result) = run_standalone_config_or_init(&cli) {
        return result;
    }
    if let Commands::Verify {
        plan: true,
        scope,
        components,
        profile,
        json,
        ..
    } = &cli.command
    {
        return plan::run(
            cli.project_root.clone(),
            cli.config.clone(),
            scope.mode(),
            components,
            profile.as_deref(),
            *json,
            &cli.plugins,
        );
    }
    run_project(
        cli.project_root,
        cli.config,
        cli.command,
        cli.replay_state_dir,
        cli.plugins,
        cli.step_cache_dir,
    )
}

fn run_standalone_report_or_explain(cli: &Cli) -> Option<Result<bool, CliError>> {
    match &cli.command {
        Commands::PodmanCapture(args) => Some(run_podman_capture(cli, args)),
        Commands::ReportVerify { .. }
        | Commands::ReportDashboard { .. }
        | Commands::ReportHistory { .. }
        | Commands::ReportExport { .. } => Some(run_report(&cli.command)),
        Commands::Explain {
            code, search, json, ..
        } => Some(run_explain(code.as_deref(), search.as_deref(), *json)),
        Commands::Findings { action } => Some(crate::findings::run(action).map_err(Into::into)),
        Commands::Mcp => Some(mcp::run(cli)),
        Commands::AgentGuidance { target, dry_run } => {
            Some(agent_guidance::run(cli, *target, *dry_run))
        }
        Commands::Diagnose {
            files,
            profile,
            json,
        } => Some(diagnose::run(cli, files, profile.as_deref(), *json)),
        _ => None,
    }
}

fn run_explain(code: Option<&str>, search: Option<&str>, json: bool) -> Result<bool, CliError> {
    match code {
        Some(code) => crate::failure::explain(code, json),
        None => crate::failure::discover(search, json),
    }
    .map_err(Into::into)
}

fn run_standalone_tools(cli: &Cli) -> Option<Result<bool, CliError>> {
    match &cli.command {
        Commands::CacheClear { json } => Some(run_cache_clear(cli, *json)),
        Commands::Plugins { lock, json } => Some(run_plugin_check(lock, *json, &cli.plugins)),
        Commands::Quality { action } => {
            Some(quality::run(action, cli.replay_state_dir.as_deref()).map_err(Into::into))
        }
        Commands::Adapter { action } => Some(run_adapter(action, cli.replay_state_dir.as_deref())),
        Commands::Compat {
            action: CompatAction::Compare { old, new, output },
        } => Some(compare_files(old, new, output)),
        _ => None,
    }
}

fn run_standalone_config_or_init(cli: &Cli) -> Option<Result<bool, CliError>> {
    match &cli.command {
        Commands::Init {
            interactive,
            project_name,
            preset,
            execution_only,
            force,
            plugin,
        } => Some(run_init_dispatch(
            cli,
            preset,
            *force,
            plugin.as_deref(),
            *interactive,
            project_name.as_deref(),
            *execution_only,
        )),
        Commands::Presets => Some(run_presets(cli.presets_dir.clone())),
        Commands::Schema {
            action: SchemaAction::Export { output, quality },
        } => Some(
            standalone_root(cli).and_then(|root| export_schema(root, output.as_deref(), *quality)),
        ),
        Commands::Config { action } => run_standalone_config_action(cli, action),
        _ => None,
    }
}

fn run_standalone_config_action(
    cli: &Cli,
    action: &ConfigAction,
) -> Option<Result<bool, CliError>> {
    match action {
        ConfigAction::Suggest { format, apply } => Some(run_suggestions(cli, format, *apply)),
        ConfigAction::Import {
            input,
            output,
            execution_only,
        } => Some(standalone_root(cli).and_then(|root| {
            crate::preset::import_arc_flow(&root, input, output, *execution_only)?;
            Ok(true)
        })),
        ConfigAction::Migrate {
            input,
            output,
            force,
        } => Some(standalone_root(cli).and_then(|root| {
            crate::preset::migrate(
                &root,
                input.clone().or_else(|| cli.config.clone()),
                output.clone(),
                *force,
            )?;
            Ok(true)
        })),
        ConfigAction::Check {
            format: ConfigFormat::Json,
        } => Some(check_config_json(
            cli.project_root.clone(),
            cli.config.clone(),
            &cli.plugins,
        )),
        _ => None,
    }
}

fn run_suggestions(cli: &Cli, format: &ConfigFormat, apply: bool) -> Result<bool, CliError> {
    crate::config::suggestions::run(
        &standalone_root(cli)?,
        cli.config.clone(),
        matches!(format, ConfigFormat::Json),
        apply,
    )
    .map_err(Into::into)
}

fn run_cache_clear(cli: &Cli, json: bool) -> Result<bool, CliError> {
    let path = cli
        .step_cache_dir
        .as_deref()
        .context("cache-clear requires --step-cache-dir")?;
    let report = crate::verify::cache::clear(path)?;
    if json {
        println!("{}", report);
    } else {
        println!("Step cache: {}", report);
    }
    Ok(report["retained"] == 0)
}

fn run_presets(directory: Option<std::path::PathBuf>) -> Result<bool, CliError> {
    let directory = directory
        .or_else(|| std::env::var_os("HARNESS_GATE_PRESETS_DIR").map(std::path::PathBuf::from));
    crate::preset::print_presets(directory.as_deref())?;
    Ok(true)
}

fn run_plugin_check(
    lock: &std::path::Path,
    json: bool,
    options: &crate::plugins::HostOptions,
) -> Result<bool, CliError> {
    let lock = if lock.is_absolute() {
        lock.to_path_buf()
    } else {
        std::env::current_dir()
            .context("read current directory")?
            .join(lock)
    };
    let root = lock.parent().context("plugin lock parent")?;
    let name = lock
        .file_name()
        .and_then(|s| s.to_str())
        .context("plugin lock filename")?;
    let result = crate::plugins::inspect(root, name, options);
    let report = match result {
        Ok(_) => {
            serde_json::json!({"schema_version":1,"valid":true,"truncated":false,"diagnostics":[]})
        }
        Err(error) => serde_json::to_value(crate::config::report_for_error(&error))
            .map_err(anyhow::Error::from)?,
    };
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(anyhow::Error::from)?
        );
    } else {
        println!("Plugin preflight: {}", report);
    }
    Ok(report["valid"] == true)
}

fn run_init(
    cli: &Cli,
    preset: &str,
    force: bool,
    plugin: Option<&str>,
    project_name: Option<&str>,
    execution_only: bool,
) -> Result<bool, CliError> {
    let root = standalone_root(cli)?;
    let prepared = crate::plugins::check(&root, &cli.plugins)?;
    if let Some(name) = plugin {
        let prepared = prepared.as_ref().context("HGPLUGIN-LOCK: init --plugin requires .harness-gate/plugins.lock.json; explicitly prepare and lock the product first")?;
        let catalog = prepared.catalogs.get(name).context("HGPLUGIN-SELECTION: selected plugin is absent from lock; review and explicitly add the exact pin")?;
        crate::preset::init_with_options(
            &root,
            preset,
            force,
            Some(catalog),
            project_name,
            execution_only,
        )?;
        return Ok(true);
    }
    if prepared.is_some() && preset != "generic" {
        return Err(anyhow::anyhow!(
            "HGPLUGIN-SELECTION: select a locked catalog with init --plugin NAME --preset NAME"
        )
        .into());
    }
    let directory = cli
        .presets_dir
        .clone()
        .or_else(|| std::env::var_os("HARNESS_GATE_PRESETS_DIR").map(std::path::PathBuf::from));
    if let Some(directory) = directory {
        crate::preset::init_with_options(
            &root,
            preset,
            force,
            Some(&directory),
            project_name,
            execution_only,
        )?;
    } else {
        crate::preset::init_with_options(&root, preset, force, None, project_name, execution_only)?;
    }
    Ok(true)
}

fn run_init_dispatch(
    cli: &Cli,
    preset: &str,
    force: bool,
    plugin: Option<&str>,
    interactive: bool,
    project_name: Option<&str>,
    execution_only: bool,
) -> Result<bool, CliError> {
    if interactive {
        run_init_interactive(cli, force, plugin, project_name, execution_only)
    } else {
        run_init(cli, preset, force, plugin, project_name, execution_only)
    }
}

/// Interactive selection keeps `run_init`'s execution path unchanged after a
/// preset is chosen; decomposition keeps both sides of the added mode simple.
fn run_init_interactive(
    cli: &Cli,
    force: bool,
    plugin: Option<&str>,
    project_name: Option<&str>,
    execution_only: bool,
) -> Result<bool, CliError> {
    let root = standalone_root(cli)?;
    let prepared = crate::plugins::check(&root, &cli.plugins)?;
    let catalog = match plugin {
        Some(name) => {
            let prepared = prepared.as_ref().context("HGPLUGIN-LOCK: init --plugin requires .harness-gate/plugins.lock.json; explicitly prepare and lock the product first")?;
            Some(
                prepared
                    .catalogs
                    .get(name)
                    .context("HGPLUGIN-SELECTION: selected plugin is absent from lock; review and explicitly add the exact pin")?
                    .clone(),
            )
        }
        None => {
            let directory = cli.presets_dir.clone().or_else(|| {
                std::env::var_os("HARNESS_GATE_PRESETS_DIR").map(std::path::PathBuf::from)
            });
            if prepared.is_some() && directory.is_some() {
                return Err(anyhow::anyhow!(
                    "HGPLUGIN-SELECTION: select a locked catalog with init --plugin NAME"
                )
                .into());
            }
            directory
        }
    };
    match crate::preset::interactive(
        &root,
        force,
        catalog.as_deref(),
        project_name,
        execution_only,
    )? {
        Some(selection) => run_init(
            cli,
            &selection.preset,
            force,
            plugin,
            Some(&selection.project_name),
            execution_only,
        ),
        None => Ok(false),
    }
}

fn standalone_root(cli: &Cli) -> Result<std::path::PathBuf, CliError> {
    Ok(cli
        .project_root
        .clone()
        .unwrap_or(std::env::current_dir().context("read current directory")?))
}

fn run_adapter(
    action: &AdapterAction,
    replay_state_dir: Option<&std::path::Path>,
) -> Result<bool, CliError> {
    if let AdapterAction::RuntimeProbeInstalled {
        request,
        trusted_host,
    } = action
    {
        let response = crate::process::runtime_host_files::run_installed(request, trusted_host)?;
        println!(
            "{}",
            serde_json::to_string(&response).map_err(anyhow::Error::from)?
        );
        return Ok(true);
    }
    if let AdapterAction::RuntimeProbeV2 {
        request,
        trusted_host,
    } = action
    {
        let response = crate::process::runtime_host_files::run_files(request, trusted_host)?;
        println!(
            "{}",
            serde_json::to_string(&response).map_err(anyhow::Error::from)?
        );
        return Ok(true);
    }
    if let AdapterAction::RuntimeProbe {
        request,
        trusted_host,
    } = action
    {
        let response = crate::process::runtime_host::run_files(request, trusted_host)?;
        println!(
            "{}",
            serde_json::to_string(&response).map_err(anyhow::Error::from)?
        );
        return Ok(true);
    }
    let AdapterAction::Run {
        request,
        trusted_keys,
        allow_network,
        allow_resources,
        allow_environment,
    } = action
    else {
        unreachable!("runtime probe handled above");
    };
    let request_path = request.clone();
    let request = crate::process::read_adapter_request(request)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let trusted_keys = trusted_keys
        .iter()
        .map(|path| {
            let bytes = fs::read(path)
                .with_context(|| format!("read trusted adapter key {}", path.display()))?;
            serde_json::from_slice(&bytes)
                .with_context(|| format!("parse trusted adapter key {}", path.display()))
        })
        .collect::<anyhow::Result<Vec<crate::process::TrustedKey>>>()?;
    let policy = crate::process::HostPolicy {
        trusted_keys,
        capabilities: crate::process::CapabilityPolicy {
            network: allow_network.iter().cloned().collect::<BTreeSet<_>>(),
            resources: allow_resources.iter().cloned().collect::<BTreeSet<_>>(),
            environment: allow_environment.iter().cloned().collect::<BTreeSet<_>>(),
        },
        replay_state_dir: Some(
            replay_state_dir
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| {
                    request_path
                        .parent()
                        .unwrap_or(std::path::Path::new("."))
                        .join(".harness-gate-adapter-replay")
                }),
        ),
        ..crate::process::HostPolicy::default()
    };
    let outcome = crate::process::run_adapter(request, &policy)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&outcome.response).map_err(anyhow::Error::from)?
    );
    Ok(true)
}

fn compare_files(
    old: &std::path::Path,
    new: &std::path::Path,
    output: &std::path::Path,
) -> Result<bool, CliError> {
    let comparison = crate::compat::compare_files(old, new)?;
    crate::utils::fs::atomic_write(
        output,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&comparison).map_err(anyhow::Error::from)?
        ),
        true,
    )
    .with_context(|| format!("write comparison report {}", output.display()))?;
    println!("Comparison written: {}", output.display());
    Ok(comparison.equivalent)
}

fn export_schema(
    root: std::path::PathBuf,
    output: Option<&std::path::Path>,
    quality: bool,
) -> Result<bool, CliError> {
    let output = output.unwrap_or_else(|| {
        std::path::Path::new(if quality {
            "schema/quality.schema.json"
        } else {
            "schema/flow.schema.json"
        })
    });
    let schema = if quality {
        crate::config::quality::schema_json()?
    } else {
        crate::config::schema_json()?
    };
    if output.is_absolute() {
        return Err(anyhow::anyhow!("schema output must be relative to the project root").into());
    }
    let path = crate::utils::fs::confined_atomic_write(&root, output, format!("{schema}\n"), true)
        .with_context(|| format!("write workflow schema {}", root.join(output).display()))?;
    println!("Schema written: {}", path.display());
    Ok(true)
}

fn check_config_json(
    root: Option<std::path::PathBuf>,
    config: Option<std::path::PathBuf>,
    plugins: &crate::plugins::HostOptions,
) -> Result<bool, CliError> {
    match Project::discover(root, config).and_then(|project| {
        project
            .config
            .validate_impact_inputs(&project.execution_root)?;
        crate::plugins::check(&project.execution_root, plugins)?;
        crate::config::quality::QualityConfig::load_optional(
            &project.execution_root,
            &project.config,
        )?;
        Ok(project)
    }) {
        Ok(project) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&project.config.diagnostics_report())
                    .map_err(anyhow::Error::from)?
            );
            Ok(true)
        }
        Err(error) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&crate::config::report_for_error(&error))
                    .map_err(anyhow::Error::from)?
            );
            Ok(false)
        }
    }
}

fn execution_json_context(
    command: &Commands,
) -> Option<(
    crate::verify::SummaryCommand,
    Option<String>,
    Option<String>,
)> {
    match command {
        Commands::Verify {
            plan: false,
            json: true,
            profile,
            scope,
            snapshot,
            snapshot_source,
            ..
        } => {
            let input_mode = if *snapshot {
                match snapshot_source.unwrap_or(crate::cli::SnapshotSource::Directory) {
                    crate::cli::SnapshotSource::Directory => "directory",
                    crate::cli::SnapshotSource::Index => "content-index",
                }
            } else {
                match scope.mode() {
                    crate::scope::ScopeMode::WorkingTree => "working-tree",
                    crate::scope::ScopeMode::Staged => "staged",
                    crate::scope::ScopeMode::Base(_) => "base",
                    crate::scope::ScopeMode::All => "all",
                }
            };
            Some((
                crate::verify::SummaryCommand::Verify,
                profile
                    .as_deref()
                    .filter(|p| !p.is_empty())
                    .map(str::to_string),
                Some(input_mode.to_string()),
            ))
        }
        Commands::Step { id, json: true, .. } => Some((
            crate::verify::SummaryCommand::Step,
            Some(format!("step:{id}")),
            Some("working-tree".to_string()),
        )),
        Commands::Hook { json: true, .. } => Some((
            crate::verify::SummaryCommand::Hook,
            None,
            Some("staged".to_string()),
        )),
        _ => None,
    }
}

fn emit_pre_invocation_json(
    context: (
        crate::verify::SummaryCommand,
        Option<String>,
        Option<String>,
    ),
    error: &CliError,
) -> Result<bool, CliError> {
    let summary = crate::verify::pre_invocation_summary(context.0, context.1, context.2, error);
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(anyhow::Error::from)?
    );
    Ok(false)
}

fn discover_project_for_command(
    root: Option<std::path::PathBuf>,
    config: Option<std::path::PathBuf>,
    command: &Commands,
) -> anyhow::Result<Project> {
    match command {
        Commands::Verify {
            snapshot_source: Some(crate::cli::SnapshotSource::Index),
            snapshot_destination,
            ..
        } => Project::discover_index_content(root, config, snapshot_destination.as_deref()),
        Commands::Verify { snapshot: true, .. } => {
            // Directory snapshots do not consult optional Git context at all.
            Project::discover_for_plan(root, config)
        }
        _ => Project::discover(root, config),
    }
}

fn run_project(
    root: Option<std::path::PathBuf>,
    config: Option<std::path::PathBuf>,
    command: Commands,
    replay_state_dir: Option<std::path::PathBuf>,
    plugins: crate::plugins::HostOptions,
    step_cache_dir: Option<std::path::PathBuf>,
) -> Result<bool, CliError> {
    let json_context = execution_json_context(&command);
    let is_config_check = matches!(
        &command,
        Commands::Config {
            action: ConfigAction::Check { .. }
        }
    );
    let mut project = match discover_project_for_command(root, config, &command) {
        Ok(project) => project,
        Err(error) if is_config_check => {
            print_human_config_error(&error);
            return Ok(false);
        }
        Err(error) => {
            let cli_error = CliError::from(error);
            if let Some(context) = json_context {
                return emit_pre_invocation_json(context, &cli_error);
            }
            return Err(cli_error);
        }
    };
    project.replay_state_dir = replay_state_dir;
    project.plugins = plugins;
    project.step_cache_dir = step_cache_dir;
    if !is_config_check {
        if let Err(error) = project.prepare() {
            let cli_error = CliError::from(error);
            if let Some(context) = json_context {
                return emit_pre_invocation_json(context, &cli_error);
            }
            return Err(cli_error);
        }
    }
    commands::run(&project, command)
}

fn print_human_config_error(error: &anyhow::Error) {
    if let Some(diagnostics) = error.downcast_ref::<crate::config::ConfigDiagnostics>() {
        eprintln!(
            "{}",
            crate::ui::error("ERROR [E1000]: configuration check failed")
        );
        eprintln!("{}", diagnostics.render_terminal());
    } else {
        eprintln!(
            "{}",
            crate::ui::error(format!(
                "ERROR [E1000]: configuration check failed: {error:#}"
            ))
        );
        let report = crate::config::report_for_error(error);
        for diagnostic in report.diagnostics {
            eprintln!("  help: {}", diagnostic.help);
        }
    }
    eprintln!("help: harness-gate explain E1000");
    eprintln!("Next: harness-gate init --preset generic");
    eprintln!("Minimal flow.toml shape:");
    eprintln!("{}", crate::config::MINIMAL_CONFIG_SNIPPET);
    eprintln!("Then run: harness-gate config check");
}

fn run_podman_capture(cli: &Cli, args: &crate::cli::PodmanCaptureArgs) -> Result<bool, CliError> {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(args.timeout_ms as u64);
    let bytes = podman_capture_bytes(cli, args)?;
    #[cfg(target_os = "linux")]
    write_podman_evidence(&bytes, deadline)?;
    // On other platforms podman_capture_bytes has already returned an error.
    #[cfg(not(any(target_os = "linux")))]
    let _ = (bytes, deadline);
    Ok(true)
}

#[cfg(target_os = "linux")]
fn write_podman_evidence(bytes: &[u8], deadline: std::time::Instant) -> anyhow::Result<()> {
    write_podman_evidence_to(1, bytes, deadline)
}

#[cfg(target_os = "linux")]
fn write_podman_evidence_to(
    fd: i32,
    bytes: &[u8],
    deadline: std::time::Instant,
) -> anyhow::Result<()> {
    struct Restore(i32, i32);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                libc::fcntl(self.0, libc::F_SETFL, self.1);
            }
        }
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    anyhow::ensure!(flags >= 0, "read Podman stdout flags");
    anyhow::ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0,
        "set Podman stdout nonblocking"
    );
    let _restore = Restore(fd, flags);
    let mut offset = 0;
    loop {
        anyhow::ensure!(
            !crate::process::cancelled() && std::time::Instant::now() < deadline,
            "Podman evidence output expired or cancelled"
        );
        if offset == bytes.len() {
            return Ok(());
        }
        let n = unsafe { libc::write(fd, bytes[offset..].as_ptr().cast(), bytes.len() - offset) };
        if n > 0 {
            offset += n as usize;
            continue;
        }
        if n == 0 {
            anyhow::bail!("Podman evidence stdout made no progress");
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error).context("write Podman evidence");
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let timeout = remaining.as_millis().min(20) as i32;
        let result = unsafe { libc::poll(&mut poll, 1, timeout) };
        if result < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(std::io::Error::last_os_error()).context("poll Podman stdout");
        }
    }
}

#[cfg(not(any(target_os = "linux")))]
fn podman_capture_bytes(
    _cli: &Cli,
    _args: &crate::cli::PodmanCaptureArgs,
) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("Podman capture requires Linux")
}

#[cfg(target_os = "linux")]
pub(crate) fn podman_capture_bytes(
    cli: &Cli,
    args: &crate::cli::PodmanCaptureArgs,
) -> anyhow::Result<Vec<u8>> {
    use gatehouse_runtime_protocol::lifecycle_v2::plan_record::{PlanInputs, PlanPort};
    anyhow::ensure!(
        args.trust_host,
        "Podman capture requires explicit --trust-host"
    );
    let root = cli
        .project_root
        .as_ref()
        .context("Podman capture requires explicit --project-root")?;
    anyhow::ensure!(
        root.is_absolute() && root.canonicalize()? == *root,
        "Podman project root must be canonical and absolute"
    );
    anyhow::ensure!(
        (1..=30000).contains(&args.timeout_ms),
        "Podman capture timeout rejected"
    );
    gatehouse_runtime_protocol::lifecycle_v2::native_image::image_route(&args.image_id)
        .map_err(anyhow::Error::msg)?;
    let mut labels = std::collections::BTreeMap::new();
    for entry in &args.label {
        let (key, value) = entry
            .split_once('=')
            .context("Podman label requires KEY=VALUE")?;
        anyhow::ensure!(
            labels.insert(key.to_owned(), value.to_owned()).is_none(),
            "duplicate Podman label"
        );
    }
    let port = match (args.container_port, args.host_port) {
        (None, None) => None,
        (Some(container), Some(host)) => Some(PlanPort { container, host }),
        _ => anyhow::bail!("Podman ports must be supplied together"),
    };
    let inputs = PlanInputs {
        name: args.name.clone(),
        labels,
        port,
    };
    inputs.validate().map_err(anyhow::Error::msg)?;
    let project = Project::discover(Some(root.clone()), cli.config.clone())?;
    let record = crate::process::podman_capture_host::capture_installed(
        &project,
        args.image_id.clone(),
        inputs,
        args.timeout_ms,
        crate::process::cancelled,
    )
    .map_err(anyhow::Error::msg)?;
    record.encode().map_err(anyhow::Error::msg)
}

#[cfg(test)]
#[cfg(target_os = "linux")]
mod podman_output_tests {
    use super::write_podman_evidence_to;
    use std::{
        fs::File,
        io::Read,
        os::fd::{AsRawFd, FromRawFd},
        time::{Duration, Instant},
    };

    #[test]
    fn pipe_output_success_deadline_and_failure_restore_flags() {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let mut reader = unsafe { File::from_raw_fd(fds[0]) };
        let writer = unsafe { File::from_raw_fd(fds[1]) };
        let fd = writer.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        write_podman_evidence_to(fd, b"evidence", Instant::now() + Duration::from_secs(1)).unwrap();
        let mut bytes = [0; 8];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"evidence");
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);
        assert!(write_podman_evidence_to(fd, b"x", Instant::now()).is_err());
        let start = Instant::now();
        assert!(write_podman_evidence_to(
            fd,
            &vec![b'x'; 1024 * 1024],
            start + Duration::from_millis(30)
        )
        .is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);
        drop(reader);
        assert!(
            write_podman_evidence_to(fd, b"x", Instant::now() + Duration::from_secs(1)).is_err()
        );
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);
        assert!(
            write_podman_evidence_to(-1, b"x", Instant::now() + Duration::from_secs(1)).is_err()
        );
    }
}
