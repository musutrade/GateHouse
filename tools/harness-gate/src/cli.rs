use crate::scope::ScopeMode;
use crate::ui::ColorMode;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::PathBuf;

const COMMAND_SECTIONS: &[(&str, &[&str])] = &[
    (
        "Daily Verification",
        &[
            "verify", "hook", "step", "scope", "secrets", "audit", "diagnose",
        ],
    ),
    (
        "Configuration & Diagnostics",
        &[
            "init",
            "presets",
            "config",
            "doctor",
            "explain",
            "schema",
            "agent-guidance",
            "mcp",
            "help",
        ],
    ),
    (
        "Reports & Findings",
        &[
            "report",
            "findings",
            "parse-logs",
            "report-verify",
            "report-dashboard",
            "report-history",
            "report-export",
        ],
    ),
    (
        "Advanced & Operations",
        &[
            "cache",
            "cache-clear",
            "cleanup",
            "lifecycle-cleanup",
            "plugins",
            "quality",
            "adapter",
            "compat",
            "podman-capture",
        ],
    ),
];

fn format_subcommand_entry(sub: &clap::Command, width: usize) -> String {
    let about = sub.get_about().map(ToString::to_string).unwrap_or_default();
    let aliases: Vec<&str> = sub.get_visible_aliases().collect();
    let suffix = match aliases.as_slice() {
        [] => String::new(),
        [alias] => format!(" [alias: {alias}]"),
        many => format!(" [aliases: {}]", many.join(", ")),
    };
    format!("  {:<width$}  {about}{suffix}\n", sub.get_name())
}

fn render_command_sections(cmd: &clap::Command) -> String {
    let by_name: HashMap<&str, &clap::Command> = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .map(|sub| (sub.get_name(), sub))
        .collect();
    let width = by_name.keys().map(|name| name.len()).max().unwrap_or(0);
    let mut rendered = String::new();
    for (heading, names) in COMMAND_SECTIONS {
        rendered.push_str(heading);
        rendered.push_str(":\n");
        for sub in names.iter().filter_map(|name| by_name.get(name)) {
            rendered.push_str(&format_subcommand_entry(sub, width));
        }
        rendered.push('\n');
    }
    rendered
}

pub(crate) fn command() -> clap::Command {
    let mut cmd = Cli::command();
    cmd.build();
    let sections = render_command_sections(&cmd);
    let template = format!(
        "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{sections}Options:\n{{options}}{{after-help}}\n"
    );
    cmd.help_template(template)
}

pub(crate) fn parse_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut matches = command().try_get_matches_from(args)?;
    Cli::from_arg_matches_mut(&mut matches)
}

pub(crate) fn parse() -> Cli {
    match parse_from(std::env::args_os()) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "harness-gate",
    version,
    about = "Configuration-driven project verification: init -> verify -> one project decision",
    arg_required_else_help = true,
    after_help = "Step 1 - Execution-only quick start (flow-only; no quality result, never quality PASS):\n  harness-gate init --preset generic\n  # Or with a reviewed external preset without quality.toml/packs:\n  harness-gate init --preset rust-api --presets-dir /path/to/GateProbes/presets --execution-only\n  harness-gate config check\n  harness-gate verify --plan --all\n  harness-gate verify --all\n\nStep 2 - Trusted quality gates (requires quality.toml + host-provisioned inputs):\n  harness-gate init --preset rust-api --presets-dir /path/to/GateProbes/presets\n  harness-gate config check && harness-gate doctor\n  # Review generated QUALITY.md; provision trusted state, signed requests and keys.\n  harness-gate verify --profile ci --all\n\n`generic` checks Git whitespace and mandatory built-in gates (no language toolchain).\nEcosystem identity is configuration/pack data; collectors measure, Rust decides.\nAdvanced interfaces: quality evaluate and adapter run (explicit trusted inputs)."
)]
pub(crate) struct Cli {
    #[command(flatten)]
    pub(crate) plugins: crate::plugins::HostOptions,
    /// Directory containing a reviewed external catalog.json and preset files.
    #[arg(long, global = true, value_name = "PATH")]
    pub presets_dir: Option<PathBuf>,
    /// Control colored terminal output.
    #[arg(long, global = true, value_enum, default_value_t = ColorMode::Auto)]
    pub(crate) color: ColorMode,

    /// Override automatic project root discovery.
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) project_root: Option<PathBuf>,

    /// Override the repository workflow configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,

    /// Host-owned durable nonce ledger shared by verify, quality collect and adapter run.
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) replay_state_dir: Option<PathBuf>,

    /// Enable local step reuse in an exclusively host-owned directory outside the project.
    #[arg(long, global = true, value_name = "PATH")]
    pub(crate) step_cache_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Commands {
    /// Explicit read-only Podman evidence capture; executes the selected project's trusted host.
    PodmanCapture(PodmanCaptureArgs),
    /// Offline report operations (verify, dashboard, history, export); never evaluate policy.
    Report {
        #[command(subcommand)]
        action: ReportAction,
    },
    /// Verify one pinned saved result and its evidence without loading a project.
    ReportVerify(ReportVerifyArgs),
    /// Combine latest report hot spots, selected trends and observed commit changes, offline.
    ReportDashboard(ReportDashboardArgs),
    /// Render one metric's history from explicitly pinned completed reports, offline.
    ReportHistory(ReportHistoryArgs),
    /// Export a completed, pinned HTML report for optional artifact delivery; never evaluate policy.
    ReportExport(ReportExportArgs),

    /// Explain a registered machine failure, CLI error or configuration diagnostic code without loading a project.
    Explain {
        /// Stable code, for example QUALITY_BLOCKED, E1401 or HGCFG-TOML-PARSE.
        #[arg(required_unless_present_any = ["list", "search"], conflicts_with_all = ["list", "search"])]
        code: Option<String>,
        /// List every supported code.
        #[arg(long, conflicts_with = "search")]
        list: bool,
        /// Search codes, titles and guidance (case-insensitive literal text).
        #[arg(long)]
        search: Option<String>,
        /// Emit machine-readable explanation JSON.
        #[arg(long)]
        json: bool,
    },
    /// Consume completed reports as diagnostic findings; never evaluate policy.
    Findings {
        #[command(subcommand)]
        action: crate::findings::Action,
    },
    /// Local authenticated step-cache management (clear).
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Clear authenticated local step-cache entries; retain unknown or modified files.
    CacheClear(CacheClearArgs),
    /// Validate an explicit plugin lock and prepared offline artifacts without a project.
    Plugins {
        #[arg(long, value_name = "PATH")]
        lock: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Advanced evidence evaluation and integration; use verify for project decisions.
    Quality {
        #[command(subcommand)]
        action: crate::app::quality::QualityAction,
    },
    /// Run the versioned serial compatibility launcher and migration tools.
    Compat {
        #[command(subcommand)]
        action: CompatAction,
    },
    /// Advanced signed adapter protocol; use verify for project orchestration.
    Adapter {
        #[command(subcommand)]
        action: AdapterAction,
    },
    /// Check local tools, configuration, Git, and test database access.
    Doctor {
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Treat warnings as failures.
        #[arg(long)]
        strict: bool,
    },
    /// Explicitly reconcile a retained lifecycle service by exact fence and invocation.
    LifecycleCleanup {
        #[arg(long)]
        service: String,
        #[arg(long)]
        fence: u64,
        #[arg(long)]
        lease_invocation: String,
    },
    /// Inspect and reclaim stale Harness-Gate resource leases.
    Cleanup {
        /// Only report stale marked resources without reclaiming them.
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show changed files and the verification components they select.
    Scope {
        #[command(flatten)]
        scope: ScopeArgs,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Repeat the in-process matcher benchmark (used by quality baselines).
        #[arg(long, hide = true, default_value_t = 0, value_name = "N")]
        benchmark_repeat: usize,
    },
    /// Scan file contents for high-confidence credential patterns and report affected paths without printing matched values.
    ///
    /// Working-tree mode scans tracked and non-ignored untracked file contents;
    /// `--staged` scans staged Git index (ACMR) contents; snapshot verification scans the manifest file set.
    Secrets {
        /// Scan staged Git index (ACMR) contents instead of tracked and non-ignored working-tree files.
        #[arg(long)]
        staged: bool,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run deterministic architecture rules and write review_context reports.
    Audit {
        /// Emit the complete audit report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run configured execution and quality gates for one blocking project decision.
    #[command(visible_alias = "check")]
    Verify {
        /// Copy a regular-file directory into a content-bound input (--all only).
        #[arg(long, requires = "all", conflicts_with_all = ["plan", "components"])]
        snapshot: bool,
        /// Select directory bytes (default) or the validated Git index as snapshot input.
        #[arg(long, value_enum, requires = "snapshot")]
        snapshot_source: Option<SnapshotSource>,
        /// New absolute snapshot directory, for host-signed requests bound to a known root.
        #[arg(long, requires = "snapshot", value_name = "PATH")]
        snapshot_destination: Option<PathBuf>,
        #[command(flatten)]
        scope: ScopeArgs,
        /// Override scope detection with a comma-separated component list.
        #[arg(
            long,
            value_delimiter = ',',
            num_args = 1..,
            conflicts_with_all = ["staged", "all", "base"]
        )]
        components: Vec<String>,
        /// Select any profile declared by configured steps.
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Explain the execution plan without running gates, commands or collectors.
        #[arg(long)]
        plan: bool,
        /// Emit machine-readable JSON (verification-plan/v1 with --plan; verification-result-summary/v1 when executing).
        #[arg(long)]
        json: bool,
        /// Opt-in bounded, redacted tail lines from verified failing step logs (0 disables excerpts).
        #[arg(long, default_value_t = 0, value_name = "N", conflicts_with = "plan")]
        failure_tail_lines: usize,
    },
    /// Run the staged, fast verification profile used by pre-commit.
    Hook {
        /// Emit a verification-result-summary/v1 JSON envelope on stdout.
        #[arg(long)]
        json: bool,
        /// Opt-in bounded, redacted tail lines from verified failing step logs (0 disables excerpts).
        #[arg(long, default_value_t = 0, value_name = "N")]
        failure_tail_lines: usize,
    },
    /// Extract one trace's error context from JSON Lines logs.
    ParseLogs {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Validate or inspect flow and optional quality configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Generate artifacts for the workflow configuration model.
    Schema {
        #[command(subcommand)]
        action: SchemaAction,
    },
    /// Run one configured full-profile step after secrets and audit gates.
    Step {
        /// Step id from flow.toml, for example api.clippy.
        id: String,
        /// Emit a verification-result-summary/v1 JSON envelope on stdout.
        #[arg(long)]
        json: bool,
        /// Opt-in bounded, redacted tail lines from verified failing step logs (0 disables excerpts).
        #[arg(long, default_value_t = 0, value_name = "N")]
        failure_tail_lines: usize,
    },
    /// Initialize flow and optional reference quality packs; use --execution-only for flow-only setup.
    Init {
        /// Choose a preset and confirm initialization in a terminal.
        #[arg(long, conflicts_with = "preset")]
        interactive: bool,
        /// Override the directory-derived project identifier.
        #[arg(long, value_name = "NAME")]
        project_name: Option<String>,
        /// Select a locked data-only plugin as the preset catalog.
        #[arg(long, conflicts_with = "presets_dir")]
        plugin: Option<String>,
        #[arg(long, default_value = "generic")]
        preset: String,
        /// Generate execution-only configuration (flow.toml, audit.toml, secrets.toml, .gitignore) without quality.toml, packs, or QUALITY.md.
        #[arg(long)]
        execution_only: bool,
        /// Replace existing .harness-gate configuration files (never removes or downgrades an existing quality.toml under --execution-only).
        #[arg(long)]
        force: bool,
    },
    /// List the generic preset and an explicitly selected external catalog.
    Presets,
    /// Run the strictly read-only MCP stdio server (zero writes, subprocesses, network, or nonce consumption).
    Mcp {
        /// Explicitly opt in to host-authorized execution MCP tools (disabled by default; requires --execution-grant).
        #[arg(long, requires = "execution_grant")]
        allow_authorized_exec: bool,
        /// Host-issued execution grant JSON outside the workspace root (requires --allow-authorized-exec).
        #[arg(long, value_name = "PATH", requires = "allow_authorized_exec")]
        execution_grant: Option<PathBuf>,
        /// Optional operator-selected Ed25519 public key JSON to verify a signed execution grant.
        #[arg(long, value_name = "PATH", requires = "execution_grant")]
        execution_trusted_key: Option<PathBuf>,
    },
    /// Preview and interactively write a managed Harness-Gate guidance block to AGENTS.md or CLAUDE.md.
    AgentGuidance {
        /// Target root-level guidance file (AGENTS.md or CLAUDE.md).
        #[arg(long, value_enum)]
        target: AgentGuidanceTarget,
        /// Print the exact preview diff without prompting or writing any file.
        #[arg(long)]
        dry_run: bool,
    },
    /// Run a non-authoritative, partial file-level diagnostic without executing steps or writing reports.
    Diagnose {
        /// Repository-relative file path(s) to diagnose (repeat --file for multiple files).
        #[arg(long = "file", value_name = "REL_PATH", required = true)]
        files: Vec<PathBuf>,
        /// Select a declared profile (defaults to project.default_profile).
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Emit the versioned file-diagnostic/v1 JSON envelope on stdout.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ReportAction {
    /// Verify one pinned saved result and its evidence without loading a project.
    Verify(ReportVerifyArgs),
    /// Combine latest report hot spots, selected trends and observed commit changes, offline.
    Dashboard(ReportDashboardArgs),
    /// Render one metric's history from explicitly pinned completed reports, offline.
    History(ReportHistoryArgs),
    /// Export a completed, pinned HTML report for optional artifact delivery; never evaluate policy.
    Export(ReportExportArgs),
}

#[derive(Debug, Args)]
pub(crate) struct ReportVerifyArgs {
    /// Existing v1/v2 history index containing exactly one invocation and trusted pins.
    #[arg(long)]
    pub(crate) input: PathBuf,
}

#[derive(Debug, Args)]
pub(crate) struct ReportDashboardArgs {
    #[arg(long)]
    pub(crate) input: PathBuf,
    #[arg(long)]
    pub(crate) output: PathBuf,
    #[command(flatten)]
    pub(crate) selection: crate::report_history::SelectionFilter,
    #[command(flatten)]
    pub(crate) query: crate::report_history::Query,
}

#[derive(Debug, Args)]
pub(crate) struct ReportHistoryArgs {
    #[arg(long)]
    pub(crate) input: PathBuf,
    #[arg(long)]
    pub(crate) output: PathBuf,
    #[arg(long)]
    pub(crate) policy: String,
    #[arg(long)]
    pub(crate) subject: String,
    #[arg(long)]
    pub(crate) metric: String,
    #[command(flatten)]
    pub(crate) query: crate::report_history::Query,
}

#[derive(Debug, Args)]
pub(crate) struct ReportExportArgs {
    /// Existing v1 history index containing exactly one publication.
    #[arg(long)]
    pub(crate) input: PathBuf,
    /// New directory outside the input tree; contains only HTML and provenance.
    #[arg(long)]
    pub(crate) output: PathBuf,
    /// Independently expected full commit identity for this report.
    #[arg(long)]
    pub(crate) commit: String,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CacheAction {
    /// Clear authenticated local step-cache entries; retain unknown or modified files.
    Clear(CacheClearArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CacheClearArgs {
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum AgentGuidanceTarget {
    #[value(name = "AGENTS.md")]
    AgentsMd,
    #[value(name = "CLAUDE.md")]
    ClaudeMd,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub(crate) enum SnapshotSource {
    Directory,
    Index,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CompatAction {
    /// Replay an existing DevRail request through the serial verifier.
    Run {
        #[arg(short, long, value_name = "PATH")]
        input: PathBuf,
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,
        /// Optional frozen/legacy result to compare in shadow mode.
        #[arg(long, value_name = "PATH")]
        old_result: Option<PathBuf>,
    },
    /// Compare two machine results after removing volatile execution fields.
    Compare {
        #[arg(long, value_name = "PATH")]
        old: PathBuf,
        #[arg(long, value_name = "PATH")]
        new: PathBuf,
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum AdapterAction {
    /// Linux read-only probe requiring a protected installation descriptor.
    RuntimeProbeInstalled {
        #[arg(long, value_name = "PATH")]
        request: PathBuf,
        #[arg(long, value_name = "PATH")]
        trusted_host: PathBuf,
    },
    /// Linux read-only v2 runtime probe using protected local host/config pins.
    RuntimeProbeV2 {
        #[arg(long, value_name = "PATH")]
        request: PathBuf,
        #[arg(long, value_name = "PATH")]
        trusted_host: PathBuf,
    },
    /// Probe a fixed runtime adapter; removal and lease changes are unsupported.
    RuntimeProbe {
        #[arg(long, value_name = "PATH")]
        request: PathBuf,
        /// Operator-protected JSON pinning the full expected request and executable.
        #[arg(long, value_name = "PATH")]
        trusted_host: PathBuf,
    },
    /// Advanced: execute one signed request; collectors measure without policy authority.
    Run {
        #[arg(short, long, value_name = "PATH")]
        request: PathBuf,
        /// Trusted Ed25519 key JSON files ({"key_id": ..., "public_key": ...}).
        #[arg(long = "trusted-key", value_name = "PATH")]
        trusted_keys: Vec<PathBuf>,
        /// Capability values allowed by the host. Repeat for multiple values.
        #[arg(long = "allow-network", value_name = "CAPABILITY")]
        allow_network: Vec<String>,
        #[arg(long = "allow-resource", value_name = "CAPABILITY")]
        allow_resources: Vec<String>,
        #[arg(long = "allow-environment", value_name = "NAME")]
        allow_environment: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum SchemaAction {
    /// Export the JSON Schema for flow.toml or quality.toml.
    Export {
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Select the quality control-plane schema.
        #[arg(long)]
        quality: bool,
    },
}

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigAction {
    /// Plan workflow configuration repairs without writing files or running steps.
    Suggest {
        #[arg(long, value_enum, default_value_t = ConfigFormat::Human)]
        format: ConfigFormat,
        /// Preview candidate edits and ask before applying them from a terminal.
        #[arg(long)]
        apply: bool,
        /// Opt-in non-interactive application of allowlisted, approval-bound edits (requires --apply and --approval).
        #[arg(long, requires_all = ["apply", "approval"])]
        non_interactive: bool,
        /// Offline JSON approval binding (root, file, source_sha256, edits, target_sha256) for --non-interactive.
        #[arg(long, value_name = "PATH", requires_all = ["apply", "non_interactive"])]
        approval: Option<PathBuf>,
    },
    /// Import compatible Arc-Flow v2 execution configuration and a parity report.
    Import {
        #[arg(long, default_value = ".arc-flow/flow.toml", value_name = "PATH")]
        input: PathBuf,
        #[arg(long, default_value = ".harness-gate/flow.toml", value_name = "PATH")]
        output: PathBuf,
        /// Limit import to declared execution config; runtime authority remains blocked.
        #[arg(long)]
        execution_only: bool,
    },
    /// Validate configuration, environment overrides, and protected steps.
    Check {
        /// Render diagnostics as a machine-readable JSON envelope.
        #[arg(long, value_enum, default_value_t = ConfigFormat::Human)]
        format: ConfigFormat,
    },
    /// Print the source or effective configuration.
    Print {
        /// Include environment overrides in the rendered TOML.
        #[arg(long)]
        resolved: bool,
        /// Print quality.toml instead of flow.toml; both planes are validated.
        #[arg(long)]
        quality: bool,
    },
    /// Convert a schema v1 flow.toml to .harness-gate/flow.toml schema v2.
    Migrate {
        /// Schema v1 flow.toml to convert (defaults to the global --config).
        #[arg(long, value_name = "PATH")]
        input: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub(crate) enum ConfigFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Args)]
pub(crate) struct ScopeArgs {
    /// Inspect only staged files.
    #[arg(long, conflicts_with_all = ["all", "base"])]
    staged: bool,
    /// Select every verification component.
    #[arg(long, conflicts_with_all = ["staged", "base"])]
    all: bool,
    /// Inspect committed changes in REF...HEAD.
    #[arg(long, value_name = "REF", conflicts_with_all = ["staged", "all"])]
    base: Option<String>,
}

impl ScopeArgs {
    pub(crate) fn mode(&self) -> ScopeMode {
        if self.staged {
            ScopeMode::Staged
        } else if self.all {
            ScopeMode::All
        } else if let Some(reference) = &self.base {
            ScopeMode::Base(reference.clone())
        } else {
            ScopeMode::WorkingTree
        }
    }
}

#[cfg(test)]
mod lifecycle_cli_tests {
    use super::*;
    #[test]
    fn recovery_requires_explicit_exact_identity_and_has_no_state_root_override() {
        let invocation = "1".repeat(32);
        let args = [
            "harness-gate",
            "lifecycle-cleanup",
            "--service",
            "db",
            "--fence",
            "4",
            "--lease-invocation",
            &invocation,
        ];
        let cli = Cli::try_parse_from(args).unwrap();
        assert!(
            matches!(cli.command, Commands::LifecycleCleanup { service, fence: 4, lease_invocation } if service == "db" && lease_invocation == invocation)
        );
        for omit in [2, 4, 6] {
            let incomplete: Vec<_> = args
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != omit && *i != omit + 1)
                .map(|(_, a)| *a)
                .collect();
            assert!(Cli::try_parse_from(incomplete).is_err());
        }
        let mut overridden = args.to_vec();
        overridden.extend(["--state-root", "/another-root"]);
        assert!(Cli::try_parse_from(overridden).is_err());
    }
}

#[derive(Debug, Args)]
pub(crate) struct PodmanCaptureArgs {
    /// Explicitly trust execution of the selected project host's declared binary.
    #[arg(long, required = true)]
    pub trust_host: bool,
    #[arg(long)]
    pub image_id: String,
    #[arg(long)]
    pub name: String,
    /// Operator label KEY=VALUE; duplicate keys are rejected.
    #[arg(long)]
    pub label: Vec<String>,
    #[arg(long, requires = "host_port")]
    pub container_port: Option<u16>,
    #[arg(long, requires = "container_port")]
    pub host_port: Option<u16>,
    #[arg(long, default_value_t = 3000, value_parser = clap::value_parser!(u32).range(1..=30000))]
    pub timeout_ms: u32,
}

#[cfg(test)]
mod podman_capture_cli_tests {
    use super::*;
    #[test]
    fn podman_capture_requires_trust_and_rejects_overrides() {
        let base = [
            "harness-gate",
            "--project-root",
            "/project",
            "podman-capture",
            "--trust-host",
            "--image-id",
            "abc",
            "--name",
            "fixture",
        ];
        assert!(Cli::try_parse_from(base).is_ok());
        assert!(Cli::try_parse_from(base.into_iter().filter(|a| *a != "--trust-host")).is_err());
        for extra in [
            vec!["--host", "/tmp/host"],
            vec!["--output", "/tmp/out"],
            vec!["--socket", "/tmp/s"],
            vec!["--container-port", "80"],
            vec!["--timeout-ms", "30001"],
        ] {
            assert!(Cli::try_parse_from(base.into_iter().chain(extra)).is_err());
        }
    }
}

#[cfg(test)]
mod machine_json_cli_tests {
    use super::*;

    #[test]
    fn verify_step_and_hook_accept_json_and_opt_in_failure_tail_lines() {
        let verify = Cli::try_parse_from(["harness-gate", "verify", "--json"]).unwrap();
        assert!(matches!(
            verify.command,
            Commands::Verify {
                plan: false,
                json: true,
                failure_tail_lines: 0,
                ..
            }
        ));
        let check = Cli::try_parse_from([
            "harness-gate",
            "check",
            "--json",
            "--failure-tail-lines",
            "15",
        ])
        .unwrap();
        assert!(matches!(
            check.command,
            Commands::Verify {
                plan: false,
                json: true,
                failure_tail_lines: 15,
                ..
            }
        ));
        let plan = Cli::try_parse_from(["harness-gate", "verify", "--plan", "--json"]).unwrap();
        assert!(matches!(
            plan.command,
            Commands::Verify {
                plan: true,
                json: true,
                failure_tail_lines: 0,
                ..
            }
        ));
        assert!(Cli::try_parse_from([
            "harness-gate",
            "verify",
            "--plan",
            "--failure-tail-lines",
            "5",
        ])
        .is_err());

        let step = Cli::try_parse_from([
            "harness-gate",
            "step",
            "api.test",
            "--json",
            "--failure-tail-lines",
            "10",
        ])
        .unwrap();
        assert!(matches!(
            step.command,
            Commands::Step {
                id,
                json: true,
                failure_tail_lines: 10
            } if id == "api.test"
        ));

        let hook = Cli::try_parse_from(["harness-gate", "hook", "--json"]).unwrap();
        assert!(matches!(
            hook.command,
            Commands::Hook {
                json: true,
                failure_tail_lines: 0
            }
        ));
    }

    #[test]
    fn mcp_exec_and_non_interactive_suggest_flags_require_explicit_bindings() {
        let default_mcp = Cli::try_parse_from(["harness-gate", "mcp"]).unwrap();
        assert!(matches!(
            default_mcp.command,
            Commands::Mcp {
                allow_authorized_exec: false,
                execution_grant: None,
                execution_trusted_key: None,
            }
        ));
        assert!(Cli::try_parse_from(["harness-gate", "mcp", "--allow-authorized-exec"]).is_err());
        assert!(
            Cli::try_parse_from(["harness-gate", "mcp", "--execution-grant", "/tmp/g.json"])
                .is_err()
        );
        assert!(Cli::try_parse_from([
            "harness-gate",
            "mcp",
            "--allow-authorized-exec",
            "--execution-grant",
            "/tmp/g.json",
            "--execution-trusted-key",
            "/tmp/k.json",
        ])
        .is_ok());

        assert!(Cli::try_parse_from([
            "harness-gate",
            "config",
            "suggest",
            "--non-interactive",
            "--approval",
            "/tmp/a.json",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "harness-gate",
            "config",
            "suggest",
            "--apply",
            "--non-interactive",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "harness-gate",
            "config",
            "suggest",
            "--apply",
            "--non-interactive",
            "--approval",
            "/tmp/a.json",
        ])
        .is_ok());
    }
}

#[cfg(test)]
mod cli_navigation_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_visible_subcommand_is_categorized_exactly_once() {
        let mut cmd = Cli::command();
        cmd.build();
        let actual: BTreeSet<&str> = cmd
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set())
            .map(clap::Command::get_name)
            .collect();
        let mut listed = BTreeSet::new();
        for (_, names) in COMMAND_SECTIONS {
            for name in *names {
                assert!(
                    listed.insert(*name),
                    "duplicate command in COMMAND_SECTIONS: {name}"
                );
            }
        }
        assert_eq!(listed, actual);
    }

    #[test]
    fn format_subcommand_entry_handles_zero_one_and_multiple_aliases() {
        let plain = clap::Command::new("plain").about("Plain command");
        assert_eq!(
            format_subcommand_entry(&plain, 6),
            "  plain   Plain command\n"
        );
        let one = clap::Command::new("verify")
            .about("Verify project")
            .visible_alias("check");
        assert_eq!(
            format_subcommand_entry(&one, 6),
            "  verify  Verify project [alias: check]\n"
        );
        let many = clap::Command::new("run")
            .about("Run check")
            .visible_aliases(["go", "exec"]);
        assert_eq!(
            format_subcommand_entry(&many, 6),
            "  run     Run check [aliases: go, exec]\n"
        );
    }

    #[test]
    fn structured_help_renders_all_four_sections_in_order() {
        let err = parse_from(["harness-gate", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);
        let rendered = err.to_string();
        let headings = [
            "Daily Verification:",
            "Configuration & Diagnostics:",
            "Reports & Findings:",
            "Advanced & Operations:",
            "Options:",
        ];
        let positions: Vec<usize> = headings
            .iter()
            .map(|heading| {
                rendered
                    .find(heading)
                    .unwrap_or_else(|| panic!("missing heading {heading} in:\n{rendered}"))
            })
            .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn parse_from_accepts_grouped_and_flat_report_and_cache_commands() {
        let grouped_verify =
            parse_from(["harness-gate", "report", "verify", "--input", "idx.json"]).unwrap();
        assert!(matches!(
            grouped_verify.command,
            Commands::Report {
                action: ReportAction::Verify(ReportVerifyArgs { ref input })
            } if input == std::path::Path::new("idx.json")
        ));
        let flat_verify =
            parse_from(["harness-gate", "report-verify", "--input", "idx.json"]).unwrap();
        assert!(matches!(
            flat_verify.command,
            Commands::ReportVerify(ReportVerifyArgs { ref input })
                if input == std::path::Path::new("idx.json")
        ));

        let grouped_dashboard = parse_from([
            "harness-gate",
            "report",
            "dashboard",
            "--input",
            "idx.json",
            "--output",
            "dash",
            "--metric",
            "risk.crap",
            "--last-days",
            "14",
        ])
        .unwrap();
        assert!(matches!(
            grouped_dashboard.command,
            Commands::Report {
                action: ReportAction::Dashboard(ReportDashboardArgs {
                    ref input,
                    ref output,
                    ..
                })
            } if input == std::path::Path::new("idx.json")
                && output == std::path::Path::new("dash")
        ));

        let grouped_history = parse_from([
            "harness-gate",
            "report",
            "history",
            "--input",
            "idx.json",
            "--output",
            "hist",
            "--policy",
            "p",
            "--subject",
            "s",
            "--metric",
            "coverage.line",
            "--last-commits",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            grouped_history.command,
            Commands::Report {
                action: ReportAction::History(ReportHistoryArgs {
                    ref policy,
                    ref subject,
                    ref metric,
                    ..
                })
            } if policy == "p" && subject == "s" && metric == "coverage.line"
        ));

        let sha = "a".repeat(40);
        let grouped_export = parse_from([
            "harness-gate",
            "report",
            "export",
            "--input",
            "idx.json",
            "--output",
            "exp",
            "--commit",
            &sha,
        ])
        .unwrap();
        assert!(matches!(
            grouped_export.command,
            Commands::Report {
                action: ReportAction::Export(ReportExportArgs { ref commit, .. })
            } if commit == &sha
        ));

        let grouped_cache = parse_from([
            "harness-gate",
            "cache",
            "clear",
            "--step-cache-dir",
            "/tmp/cache",
            "--json",
        ])
        .unwrap();
        assert_eq!(
            grouped_cache.step_cache_dir,
            Some(PathBuf::from("/tmp/cache"))
        );
        assert!(matches!(
            grouped_cache.command,
            Commands::Cache {
                action: CacheAction::Clear(CacheClearArgs { json: true })
            }
        ));

        let flat_cache = parse_from([
            "harness-gate",
            "--step-cache-dir",
            "/tmp/cache",
            "cache-clear",
        ])
        .unwrap();
        assert!(matches!(
            flat_cache.command,
            Commands::CacheClear(CacheClearArgs { json: false })
        ));

        assert!(parse_from(["harness-gate", "report", "unknown"]).is_err());
        assert!(parse_from(["harness-gate", "cache", "unknown"]).is_err());
    }
}
