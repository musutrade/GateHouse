#![cfg(unix)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

#[test]
#[cfg(target_os = "linux")]
fn arc_admin_required_commands_fail_through_generic_hooks() {
    let output = TempDir::new().unwrap();
    success(
        Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/arc-admin/negative/run.py"))
            .args([
                "--harness-gate",
                env!("CARGO_BIN_EXE_harness-gate"),
                "--output",
            ])
            .arg(output.path())
            .output()
            .unwrap(),
    );
    let cases: Value =
        serde_json::from_slice(&fs::read(output.path().join("commands.json")).unwrap()).unwrap();
    assert_eq!(cases["schema"], "arc-admin-negative-commands/v1");
    assert_eq!(cases["frozen_sources_unchanged"], true);
    assert_eq!(cases["disposable_fixtures_removed"], true);
    assert_eq!(cases["frozen_source_hashes"].as_object().unwrap().len(), 10);
    let list = cases["cases"].as_array().unwrap();
    assert_eq!(list.len(), 6);
    for case in list {
        let injected = case["injected_exit_code"].as_i64().unwrap();
        let expected_exit = if injected == 0 { 0 } else { 1 };
        assert_eq!(case["expected_exit_code"].as_i64(), Some(expected_exit));
        assert_eq!(case["receipt"]["exit_code"].as_i64(), Some(expected_exit));
        assert_eq!(case["report"]["passed"].as_bool(), Some(injected == 0));
        assert_eq!(case["report"]["evidence_complete"].as_bool(), Some(true));
        assert_ne!(case["absent_ci"]["exit_code"].as_i64(), Some(0));
    }
}

const FLOW: &str = r#"
version = 2
[project]
name = "boundary"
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
id = "probe"
label = "probe"
component = "project"
profiles = ["full", "hook"]
program = "sh"
args = ["probe.sh", "original"]
cwd = "{root}"
log = "probe.log"
timeout_secs = 20
"#;

fn command(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_harness-gate"));
    command.arg("--project-root").arg(root);
    command
        .env_remove("GH93_DOCTOR_ENV")
        .env_remove("GH93_SERVICE_ENV");
    command
}

fn success(output: Output) -> Output {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn git(root: &Path, args: &[&str]) {
    success(
        Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .unwrap(),
    );
}

fn fixture() -> TempDir {
    let root = TempDir::new().unwrap();
    success(
        command(root.path())
            .args(["init", "--preset", "generic"])
            .output()
            .unwrap(),
    );
    git(root.path(), &["init"]);
    fs::write(root.path().join(".harness-gate/flow.toml"), FLOW).unwrap();
    fs::write(root.path().join("probe.sh"), "echo probe-ran\n").unwrap();
    root
}

fn report(root: &Path) -> Value {
    serde_json::from_slice(&fs::read(root.join(".harness-gate/reports/test_result.json")).unwrap())
        .unwrap()
}

fn assert_sealed_evidence(json: &Value) {
    assert_eq!(json["evidence_complete"], true);
    let directory = Path::new(json["report_directory"].as_str().unwrap());
    let manifest: Value =
        serde_json::from_slice(&fs::read(directory.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["invocation_id"], json["invocation_id"]);
    let artifacts = manifest["artifacts"].as_array().unwrap();
    assert!(!artifacts.is_empty());
    for artifact in artifacts {
        let path = artifact["path"].as_str().unwrap();
        let bytes = fs::read(directory.join(path)).unwrap();
        assert_eq!(artifact["size_bytes"], bytes.len(), "{path}");
        assert_eq!(
            artifact["sha256"],
            format!("{:x}", Sha256::digest(&bytes)),
            "{path}"
        );
    }
}

/// ADR-0049: an unknown application runner participates without a core registry,
/// framework parser, or quality collector. Renaming it must preserve blocking.
#[test]
fn project_owned_runner_replacement_preserves_generic_command_gate() {
    for runner in ["nebula-e2e", "quasar-api"] {
        for exit_code in [0, 7] {
            let root = fixture();
            let flow = FLOW
                .replace("id = \"probe\"", &format!("id = \"{runner}\""))
                .replace("program = \"sh\"", &format!("program = \"{runner}\""))
                .replace(
                    "args = [\"probe.sh\", \"original\"]",
                    "args = [\"project-assertion\"]",
                );
            fs::write(root.path().join(".harness-gate/flow.toml"), flow).unwrap();
            let executable = root.path().join(runner);
            fs::write(
                &executable,
                format!("#!/bin/sh\n[ \"$1\" = project-assertion ] || exit 9\necho project-owned-result\nexit {exit_code}\n"),
            )
            .unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
            success(
                command(root.path())
                    .args(["config", "check"])
                    .output()
                    .unwrap(),
            );
            let output = command(root.path())
                .env(
                    "PATH",
                    std::env::join_paths(std::iter::once(root.path().to_path_buf()).chain(
                        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()),
                    ))
                    .unwrap(),
                )
                .args(["verify", "--profile", "full", "--all"])
                .output()
                .unwrap();
            assert_eq!(output.status.success(), exit_code == 0, "{runner}");
            let json = report(root.path());
            assert_eq!(json["passed"], exit_code == 0);
            let step = json["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|step| step["step_id"] == runner)
                .expect("unknown project runner must execute and retain its identity");
            assert_eq!(step["passed"], exit_code == 0);
            assert!(fs::read_to_string(step["log"].as_str().unwrap())
                .unwrap()
                .contains("project-owned-result"));
            assert_sealed_evidence(&json);
        }
    }
}

#[test]
fn doctor_kinds_execute_success_required_failure_and_optional_warning() {
    let cases = [
        (
            "command",
            "program = 'sh'\nargs = ['-c', 'echo ready']",
            "program = 'sh'\nargs = ['-c', 'echo broken >&2; exit 7']",
        ),
        (
            "path",
            "path = 'version.txt'\npath_type = 'file'",
            "path = 'version.txt'\npath_type = 'directory'",
        ),
        ("glob", "pattern = '*.txt'", "pattern = '*.absent'"),
        ("env", "name = 'GH93_PRESENT'", "name = 'GH93_DOCTOR_ENV'"),
        (
            "env-or-file",
            "env = 'GH93_DOCTOR_ENV'\npath = 'version.txt'\ncontains = '1.2.3'",
            "env = 'GH93_DOCTOR_ENV'\npath = 'version.txt'\ncontains = 'missing'",
        ),
        (
            "git-config",
            "key = 'boundary.value'\nexpected = 'ready'",
            "key = 'boundary.value'\nexpected = 'wrong'",
        ),
        ("git-remotes", "", ""),
        (
            "version",
            "program = 'sh'\nargs = ['-c', 'echo v1.2.3']\npath = 'version.txt'\ntrim_prefix = 'v'",
            "program = 'sh'\nargs = ['-c', 'echo v9']\npath = 'version.txt'\ntrim_prefix = 'v'",
        ),
        ("service", "service = 'available'", "service = 'missing'"),
    ];
    for (kind, pass, fail) in cases {
        let root = fixture();
        fs::write(root.path().join("version.txt"), "1.2.3\n").unwrap();
        git(root.path(), &["config", "boundary.value", "ready"]);
        git(
            root.path(),
            &[
                "remote",
                "add",
                "origin",
                "https://example.invalid/repo.git",
            ],
        );
        for (fields, required, strict, expected_level, exit) in [
            (pass, true, false, "pass", 0),
            (fail, true, false, "fail", 1),
            (fail, false, false, "warn", 0),
            (fail, false, true, "warn", 1),
        ] {
            if kind == "git-remotes" && expected_level != "pass" {
                git(
                    root.path(),
                    &[
                        "remote",
                        "set-url",
                        "origin",
                        concat!("https://", "fixture:dummy@example.invalid/repo.git"),
                    ],
                );
            }
            let flow = format!("{FLOW}\n[services.available]\nkind = 'environment'\nsource_env = 'GH93_PRESENT'\ninject_env = 'AVAILABLE_URL'\n[services.missing]\nkind = 'environment'\nsource_env = 'GH93_SERVICE_ENV'\ninject_env = 'MISSING_URL'\n[[doctor.checks]]\nid = 'boundary'\nlabel = 'boundary'\nkind = '{kind}'\nrequired = {required}\nhelp = 'fixture remediation'\n{fields}\n");
            fs::write(root.path().join(".harness-gate/flow.toml"), flow).unwrap();
            let mut cmd = command(root.path());
            cmd.env("GH93_PRESENT", "ready").args(["doctor", "--json"]);
            if strict {
                cmd.arg("--strict");
            }
            let output = cmd.output().unwrap();
            assert_eq!(
                output.status.code(),
                Some(exit),
                "{kind}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(output.stderr.is_empty(), "{kind}: unexpected stderr");
            let json: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["checks"][0]["level"], expected_level, "{kind}");
            assert_eq!(json["failures"], usize::from(expected_level == "fail"));
            assert_eq!(json["warnings"], usize::from(expected_level == "warn"));
            if expected_level != "pass" {
                assert!(json["checks"][0]["detail"]
                    .as_str()
                    .unwrap()
                    .contains("fixture remediation"));
            }
        }
    }
}

#[test]
fn cli_selection_profile_alias_and_discovery_boundaries() {
    let root = fixture();
    for args in [
        vec!["verify", "--components", "project"],
        vec!["check", "--all", "--profile", "hook"],
        vec!["step", "probe"],
    ] {
        success(command(root.path()).args(args).output().unwrap());
        assert_eq!(report(root.path())["passed"], true);
    }
    for (args, code) in [
        (vec!["verify", "--all", "--profile", "absent"], "E1401"),
        (vec!["step", "absent"], "E1401"),
        (vec!["verify", "--components", "absent"], "E1000"),
    ] {
        let output = command(root.path()).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
    }
    let output = command(root.path())
        .args(["verify", "--all", "--staged"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used"));
    let nested = root.path().join("nested/deep");
    fs::create_dir_all(&nested).unwrap();
    success(
        Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .args(["config", "check"])
            .current_dir(nested)
            .output()
            .unwrap(),
    );
    let empty = TempDir::new().unwrap();
    let output = command(empty.path())
        .args(["config", "check"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("E1000"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn staged_content_controls_result_and_snapshots_are_cleaned_after_failure() {
    for (staged_exit, working_exit) in [(7, 0), (0, 7)] {
        let root = fixture();
        let temp = TempDir::new().unwrap();
        fs::write(
            root.path().join("probe.sh"),
            format!("echo staged-probe\nexit {staged_exit}\n"),
        )
        .unwrap();
        git(root.path(), &["add", "."]);
        fs::write(
            root.path().join("probe.sh"),
            format!("echo working-probe\nexit {working_exit}\n"),
        )
        .unwrap();
        let output = command(root.path())
            .env("TMPDIR", temp.path())
            .args(["verify", "--staged"])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(i32::from(staged_exit != 0)),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json = report(root.path());
        assert_eq!(json["passed"], staged_exit == 0);
        assert_sealed_evidence(&json);
        assert!(!Path::new(json["execution_root"].as_str().unwrap()).exists());
        assert!(json["source_identity"]
            .as_str()
            .unwrap()
            .starts_with("git-tree:"));
        let step = json["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["step_id"] == "probe")
            .unwrap();
        let log = fs::read_to_string(step["log"].as_str().unwrap()).unwrap();
        assert!(log.contains("staged-probe"));
        assert!(!log.contains("working-probe"));
        assert_eq!(
            fs::read_dir(temp.path()).unwrap().count(),
            0,
            "snapshot leaked"
        );
        let output = command(root.path())
            .args(["verify", "--all"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(i32::from(working_exit != 0)));
    }
    let root = fixture();
    let temp = TempDir::new().unwrap();
    fs::write(
        root.path().join(".harness-gate/flow.toml"),
        "invalid TOML = [",
    )
    .unwrap();
    git(root.path(), &["add", "."]);
    fs::write(root.path().join(".harness-gate/flow.toml"), FLOW).unwrap();
    let output = command(root.path())
        .env("TMPDIR", temp.path())
        .args(["verify", "--staged"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("E1000"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    assert!(!root
        .path()
        .join(".harness-gate/reports/test_result.json")
        .exists());
}

#[test]
fn configured_runner_service_isolation_and_shards_match_the_executed_process() {
    for isolation in ["shared", "schema-per-worker", "database-per-worker"] {
        for sharded in [false, true] {
            let root = fixture();
            let threads = if isolation == "shared" { 1 } else { 2 };
            let runner = format!("\n[steps.runner]\nversion = 2\nkind = 'custom'\nthreads = {threads}\nthreads_env = 'PROBE_THREADS'\nthreads_args = ['--workers={{threads}}']\nargs = ['inserted']\nargs_position = 1\nresult_format = 'regex'\nisolation = '{isolation}'\n");
            let mut flow = FLOW.replace(
                "timeout_secs = 20",
                "timeout_secs = 20\nservices = ['fixture']\nremove_env = ['GH93_REMOVED']",
            );
            flow.push_str(&runner);
            flow.push_str("\n[services.fixture]\nkind = 'environment'\nsource_env = 'GH93_SERVICE_ENV'\ninject_env = 'PROBE_SERVICE'\n");
            if sharded {
                flow.push_str("\n[execution.shards.probe]\nindex = 1\ntotal = 3\n");
            }
            fs::write(root.path().join(".harness-gate/flow.toml"), &flow).unwrap();
            fs::write(
                root.path().join("probe.sh"),
                r#"python3 - "$@" <<'PY'
import json, os, sys
from pathlib import Path
Path('observed.json').write_text(json.dumps({'args': sys.argv[1:], 'env': dict(os.environ)}))
print('probe-ran')
PY
"#,
            )
            .unwrap();
            success(
                command(root.path())
                    .env("GH93_SERVICE_ENV", "fixture-value")
                    .env("GH93_REMOVED", "must-disappear")
                    .args(["verify", "--all"])
                    .output()
                    .unwrap(),
            );
            let observed: Value =
                serde_json::from_slice(&fs::read(root.path().join("observed.json")).unwrap())
                    .unwrap();
            let json = report(root.path());
            assert_eq!(json["passed"], true);
            assert_sealed_evidence(&json);
            let step = json["steps"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["step_id"] == "probe")
                .unwrap();
            let metadata = &step["runner"];
            assert_eq!(
                metadata["effective_args"],
                serde_json::json!([
                    "probe.sh",
                    "inserted",
                    "original",
                    format!("--workers={threads}")
                ])
            );
            assert_eq!(
                observed["args"],
                serde_json::json!(["inserted", "original", format!("--workers={threads}")])
            );
            assert_eq!(observed["env"]["PROBE_SERVICE"], "fixture-value");
            assert_eq!(observed["env"]["PROBE_THREADS"], threads.to_string());
            assert!(observed["env"].get("GH93_REMOVED").is_none());
            for (name, value) in metadata["environment"].as_object().unwrap() {
                assert_eq!(&observed["env"][name], value, "{name}");
            }
            assert_eq!(metadata["isolation"], isolation);
            if isolation == "shared" {
                assert_eq!(metadata["lock_decision"], "not-required");
                assert!(metadata["worker_ids"].as_array().unwrap().is_empty());
            } else {
                assert_eq!(metadata["lock_decision"], "invocation-scoped");
                assert_eq!(metadata["worker_ids"].as_array().unwrap().len(), 2);
                let state_root = Path::new(metadata["isolation_root"].as_str().unwrap());
                assert!(
                    !state_root.join("probe.json").exists(),
                    "isolation allocation must be released"
                );
            }
            if sharded {
                assert_eq!(metadata["shard_index"], 1);
                assert_eq!(metadata["shard_total"], 3);
                assert_eq!(metadata["merge_identity"], "probe:shard-1/3");
            } else {
                assert!(metadata["shard_index"].is_null());
            }

            // Validation must reject collisions and malformed runner/shard inputs before spawn.
            let mut invalid_flows = vec![
                flow.replace(
                    "threads_env = 'PROBE_THREADS'",
                    "threads_env = 'PROBE_SERVICE'",
                ),
                flow.replace("args_position = 1", "args_position = 99"),
                flow.replace(&format!("threads = {threads}"), "threads = 0"),
            ];
            if sharded {
                invalid_flows.push(flow.replace("index = 1", "index = 4"));
            }
            for invalid in invalid_flows {
                fs::remove_file(root.path().join("observed.json")).unwrap_or(());
                fs::write(root.path().join(".harness-gate/flow.toml"), &invalid).unwrap();
                let output = command(root.path())
                    .env("GH93_SERVICE_ENV", "fixture-value")
                    .args(["verify", "--all"])
                    .output()
                    .unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(1),
                    "invalid flow: {invalid}\nstdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("E1000"),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(!root.path().join("observed.json").exists());
                assert_eq!(
                    report(root.path()),
                    json,
                    "invalid config must not overwrite prior evidence"
                );
            }
        }
    }
}

// The installed test adapter is an ELF launcher around a fixed Python fixture.
// It never invokes a container engine. Core still validates installation bytes,
// response bindings, journal transitions and ownership through its real host path.
#[cfg(target_os = "linux")]
fn failing_cleanup_lifecycle(root: &Path) -> std::path::PathBuf {
    use std::{os::unix::fs::PermissionsExt, sync::OnceLock};
    static BINARY: OnceLock<Vec<u8>> = OnceLock::new();
    let binary = BINARY.get_or_init(|| {
        let script = r#"
import json, sys
from pathlib import Path
r = json.load(sys.stdin)
op = r['operation']
p = Path(r['binding']['engine_binding']['socket_path'])
k = op['kind']
observation = {'api_version':'5.7.0','server_version':'5.7.0','daemon_id':'fixture-host'}
r['observations'] = {'observed_before':observation,'observed_after':observation}
if k == 'resolve-image':
    outcome = {'kind':'image','image_id':'sha256:'+'e'*64,'repo_digests':[]}
elif k == 'create':
    obj = {'object_id':'a'*64,'image_id':op['image_id'],'name':op['name'],'labels':op['labels'],'state':'created','ports':[]}
    p.write_text(json.dumps(obj))
    outcome = {'kind':'created','object':obj}
elif k == 'start':
    obj = json.loads(p.read_text())
    obj['state'] = 'running'
    obj['ports'] = [{'container_port':5432,'protocol':'tcp','host_ip':'127.0.0.1','host_port':15432}]
    p.write_text(json.dumps(obj))
    outcome = {'kind':'started','object':obj}
elif k == 'health-exec':
    p.with_suffix('.healthy').write_text('ready')
    outcome = {'kind':'health','exec_id':'b'*64,'exit_code':0,'object':json.loads(p.read_text())}
elif k == 'status' and not p.with_suffix('.healthy').exists():
    outcome = {'kind':'status','object':json.loads(p.read_text())}
else:
    # Cleanup observes uncertainty, never a fabricated absence or successful stop.
    outcome = {'kind':'unknown','reason':'transport'}
    r['observations'] = None
r['outcome'] = outcome
print(json.dumps(r,sort_keys=True,separators=(',',':')),end='')
"#;
        let python = success(Command::new("python3").args(["-c", "import sys; print(sys.executable)"]).output().unwrap());
        let python = String::from_utf8(python.stdout).unwrap();
        let source = format!("fn main() {{ let s = std::process::Command::new({:?}).args([\"-c\", {:?}]).status().unwrap(); std::process::exit(s.code().unwrap_or(1)); }}", python.trim(), script);
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("fixture.rs"), source).unwrap();
        success(Command::new("rustc").arg(dir.path().join("fixture.rs")).arg("-o").arg(dir.path().join("fixture")).output().unwrap());
        fs::read(dir.path().join("fixture")).unwrap()
    });
    let dir = root.join("installed-lifecycle");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let executable = dir.join("adapter");
    fs::write(&executable, binary).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
    let save = |name: &str, value: Value| {
        let path = dir.join(name);
        let bytes = serde_json::to_vec(&value).unwrap();
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        (path, format!("{:x}", Sha256::digest(&bytes)))
    };
    let (config, config_sha) = save(
        "config.json",
        serde_json::json!({
            "schema":"gate-runtime/lifecycle-config-v1", "engine_binding":{
                "engine":"podman", "transport":"unix-http", "api_version":"5.7.0", "server_version":"5.7.0",
                "socket_path":root.join("runtime-object.json"), "socket_uid":unsafe { libc::geteuid() },
                "principal_uid":unsafe { libc::geteuid() }, "rootless":true, "daemon_id":"fixture-host", "scope":"/fixture/storage"
            }
        }),
    );
    let (installation, installation_sha) = save(
        "installation.json",
        serde_json::json!({
            "schema":"gate-runtime/lifecycle-installation-v1", "product":"podman-lifecycle", "version":"0.3.0",
            "protocol":"gate-runtime/lifecycle-v1", "executable_path":executable,
            "executable_sha256":format!("{:x}",Sha256::digest(binary)), "config_schema":"gate-runtime/lifecycle-config-v1"
        }),
    );
    save("host.json", serde_json::json!({"schema":"gate-runtime/lifecycle-host-v1",
        "installation_path":installation,"installation_sha256":installation_sha,"config_path":config,"config_sha256":config_sha})).0
}

#[test]
fn verification_cleanup_cancel_and_report_precedence_retains_resource_evidence() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    for (cancel, block_report) in [(false, false), (true, false), (true, true)] {
        // Linux exercises installed Podman lifecycle cleanup failure. Other Unix
        // hosts have no mutation host and exercise cancellation/report precedence
        // with an external service, never the retired CLI implementation.
        let root = tempfile::Builder::new()
            .prefix("failure-lifecycle-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::var_os("HOME").unwrap())
            .unwrap();
        success(
            command(root.path())
                .args(["init", "--preset", "generic"])
                .output()
                .unwrap(),
        );
        git(root.path(), &["init"]);
        let flow = FLOW.replace(
            "timeout_secs = 20",
            "timeout_secs = 20\nservices = ['fixture']",
        );
        #[cfg(target_os = "linux")]
        let flow = format!("{flow}\n[services.fixture]\nkind='docker'\nruntime='podman'\nimage='fixture:local'\ninject_env='PROBE_SERVICE'\nstartup_timeout_secs=20\ncontainer_port=5432\nhealthcheck=['ready']\nconnection='fixture:{{host_port}}'\nlifecycle_host={}\n", toml::Value::String(failing_cleanup_lifecycle(root.path()).to_string_lossy().into_owned()));
        #[cfg(not(target_os = "linux"))]
        let flow = format!("{flow}\n[services.fixture]\nkind='environment'\nsource_env='HG_FAILURE_EXTERNAL'\ninject_env='PROBE_SERVICE'\n");
        fs::write(root.path().join(".harness-gate/flow.toml"), flow).unwrap();
        fs::write(
            root.path().join("probe.sh"),
            if cancel {
                "echo $$ > started.tmp\nmv started.tmp started\nexec sleep 30\n"
            } else {
                "echo completed\n"
            },
        )
        .unwrap();
        if block_report {
            fs::create_dir_all(root.path().join(".harness-gate/reports/test_result.json")).unwrap();
        }
        let mut child = command(root.path())
            .env("HG_FAILURE_EXTERNAL", "fixture://external")
            .args(["verify", "--all"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut task_pid = None;
        if cancel {
            let deadline = Instant::now() + Duration::from_secs(25);
            while !root.path().join("started").exists() {
                if Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                    let _ = child.kill();
                    let output = child.wait_with_output().unwrap();
                    let retained = root.keep();
                    panic!(
                        "task did not start; fixture retained at {}: stdout={} stderr={}",
                        retained.display(),
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            task_pid = Some(
                fs::read_to_string(root.path().join("started"))
                    .unwrap()
                    .trim()
                    .parse::<libc::pid_t>()
                    .unwrap(),
            );
            assert_eq!(
                unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) },
                0
            );
        }
        let output = child.wait_with_output().unwrap();
        let failed = cancel || cfg!(target_os = "linux");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(i32::from(failed)), "{stderr}");
        if failed {
            let expected_code = if block_report {
                "E1404"
            } else if cancel {
                "E1402"
            } else {
                "E1403"
            };
            assert!(
                stderr.contains(&format!("ERROR [{expected_code}]")),
                "{stderr}"
            );
        }
        #[cfg(target_os = "linux")]
        assert!(
            stderr.contains("lifecycle cleanup retained the resource"),
            "{stderr}"
        );
        if let Some(pid) = task_pid {
            assert_eq!(
                unsafe { libc::kill(pid, 0) },
                -1,
                "cancelled child still alive"
            );
        }
        let paths = fs::read_dir(root.path().join(".harness-gate/reports/invocations"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(paths.len(), 1);
        let json: Value =
            serde_json::from_slice(&fs::read(paths[0].join("test_result.json")).unwrap()).unwrap();
        if failed {
            assert_eq!(json["passed"], false);
        } else {
            assert_eq!(json["passed"], true);
        }
        let task = json["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["step_id"] == "probe")
            .unwrap();
        assert_eq!(task["cancelled"], cancel);
        assert_eq!(task["passed"], !cancel);
        assert_sealed_evidence(&json);
        if !block_report {
            assert_eq!(report(root.path()), json);
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(json["services"][0]["status"], "LEAKED");
            let cleanup = json["steps"].as_array().unwrap().last().unwrap();
            assert_eq!(cleanup["label"], "service cleanup");
            assert_eq!(cleanup["passed"], false);
            let object: Value =
                serde_json::from_slice(&fs::read(root.path().join("runtime-object.json")).unwrap())
                    .unwrap();
            assert_eq!(object["state"], "running");
            assert_eq!(object["object_id"], "a".repeat(64));
            use gatehouse_runtime_protocol::lifecycle::journal::ServiceSlot;
            let project_identity = root.path().canonicalize().unwrap();
            let base = ServiceSlot::project_state_base(&project_identity).unwrap();
            let slot = ServiceSlot::mapped_root(
                &base,
                project_identity.to_str().unwrap(),
                "service:fixture",
            )
            .unwrap();
            assert!(
                slot.is_dir(),
                "failed cleanup retains the fixed lifecycle reservation"
            );
            let reservation: Value =
                serde_json::from_slice(&fs::read(slot.join("service.json")).unwrap()).unwrap();
            assert_eq!(reservation["released"], false);
            assert_eq!(
                reservation["resolve"]["binding"]["resource_id"],
                "service:fixture"
            );
            assert_eq!(reservation["plan"]["name"], object["name"]);
            assert_eq!(reservation["plan"]["labels"], object["labels"]);
            let journal = slot.join(format!(
                "journal-{}",
                reservation["resolve"]["binding"]["lease_invocation"]
                    .as_str()
                    .unwrap()
            ));
            assert!(
                journal.join("lease.json").is_file(),
                "failed cleanup retains the bound journal"
            );
        }
        let leases = root.path().join(".harness-gate/reports/leases");
        let legacy = fs::read_dir(&leases)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .count();
        assert_eq!(
            legacy, 0,
            "installed or external service must not allocate a legacy container lease"
        );
        let project_identity = root.path().canonicalize().unwrap();
        let project_identity = project_identity.to_str().unwrap();
        let invocation_id = json["invocation_id"].as_str().unwrap();
        let locks = leases.join("report-directory-locks");
        assert!(fs::symlink_metadata(&locks).unwrap().file_type().is_dir());
        let sidecars = fs::read_dir(&locks)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(sidecars.len(), 1, "one invocation has one stable lock");
        assert!(sidecars[0].file_type().unwrap().is_file());
        assert_eq!(
            sidecars[0].path().extension(),
            Some(std::ffi::OsStr::new("lock"))
        );
        let invocation_key = format!(
            "{:x}",
            Sha256::digest(format!("invocation:{invocation_id}").as_bytes())
        );
        assert_eq!(
            sidecars[0].file_name(),
            std::ffi::OsStr::new(&format!("{}.lock", &invocation_key[..16]))
        );
        // Invocation Drop releases the report lease even when lifecycle cleanup
        // or current-report publication fails. The unresolved service has its
        // own fixed lifecycle journal, not a legacy JSON marker.
        let released: Value =
            serde_json::from_slice(&fs::read(sidecars[0].path()).unwrap()).unwrap();
        assert_eq!(
            released,
            serde_json::json!({
                "schema_version": 1,
                "invocation_id": invocation_id,
                "project_identity": project_identity,
                "root": paths[0].canonicalize().unwrap(),
            })
        );
        fs::write(leases.join("invalid.json"), "not JSON").unwrap();
        let cleanup = command(root.path()).args(["cleanup"]).output().unwrap();
        assert!(!cleanup.status.success());
        assert!(leases.join("invalid.json").is_file());
    }
}

#[test]
fn extracted_cli_handlers_preserve_text_json_and_hook_snapshot_contracts() {
    let root = fixture();
    let doctor = success(command(root.path()).args(["doctor"]).output().unwrap());
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("harness-gate doctor"));
    let scope = success(
        command(root.path())
            .args(["scope", "--all", "--benchmark-repeat", "2"])
            .output()
            .unwrap(),
    );
    let benchmark: Value = serde_json::from_slice(&scope.stdout).unwrap();
    assert!(benchmark.is_object());
    let scope = success(
        command(root.path())
            .args(["scope", "--all", "--json"])
            .output()
            .unwrap(),
    );
    let scope: Value = serde_json::from_slice(&scope.stdout).unwrap();
    assert_eq!(scope["mode"], "all");
    assert!(scope["components"]
        .as_array()
        .unwrap()
        .contains(&Value::String("project".into())));
    let secrets = success(
        command(root.path())
            .args(["secrets", "--json"])
            .output()
            .unwrap(),
    );
    let clean: Value = serde_json::from_slice(&secrets.stdout).unwrap();
    assert_eq!(clean["passed"], true);
    // A deterministic rule avoids placing real credentials in fixtures.
    let config_path = root.path().join(".harness-gate/secrets.toml");
    let config = fs::read_to_string(&config_path).unwrap();
    fs::write(
        config_path,
        format!(
            "{config}\n[[rules]]\nid = 'fixture'\nkind = 'direct'\npattern = 'GH94_SENTINEL'\n"
        ),
    )
    .unwrap();
    fs::write(root.path().join("credential.txt"), "GH94_SENTINEL").unwrap();
    let rejected = command(root.path()).args(["secrets"]).output().unwrap();
    assert!(!rejected.status.success());
    let stderr = String::from_utf8_lossy(&rejected.stderr);
    assert!(stderr.contains("credential.txt"));
    assert!(stderr.contains("error[SECRET_SCAN_FAILURE]"));
    assert!(stderr.contains("harness-gate explain SECRET_SCAN_FAILURE"));
    let secret_report_path = root.path().join(".harness-gate/reports/secret_scan.json");
    assert!(secret_report_path.is_file());
    assert!(stderr.contains(secret_report_path.to_str().unwrap()));
    assert!(!stderr.contains("GH94_SENTINEL"));
    let json_rejected = command(root.path())
        .args(["secrets", "--json"])
        .output()
        .unwrap();
    assert!(!json_rejected.status.success());
    assert!(json_rejected.stderr.is_empty());
    let secret_report: Value = serde_json::from_slice(&json_rejected.stdout).unwrap();
    assert_eq!(secret_report["passed"], false);
    assert!(secret_report["findings"]
        .as_array()
        .unwrap()
        .contains(&Value::String("credential.txt".into())));
    fs::remove_file(root.path().join("credential.txt")).unwrap();
    // The rule itself contains the sentinel, so restore it before snapshotting.
    fs::write(root.path().join(".harness-gate/secrets.toml"), config).unwrap();
    git(root.path(), &["add", "."]);
    git(
        root.path(),
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
    );
    fs::write(root.path().join("probe.sh"), "echo staged-hook\n").unwrap();
    git(root.path(), &["add", "probe.sh"]);
    fs::write(
        root.path().join("probe.sh"),
        "echo unstaged-hook >&2\nexit 9\n",
    )
    .unwrap();
    // Model macOS's symlinked temporary directory on every Unix runner.
    let temporary = TempDir::new().unwrap();
    let actual = temporary.path().join("actual");
    let alias = temporary.path().join("alias");
    fs::create_dir(&actual).unwrap();
    std::os::unix::fs::symlink(&actual, &alias).unwrap();
    success(
        command(root.path())
            .env("TMPDIR", &alias)
            .args(["hook"])
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read_dir(&actual).unwrap().count(), 0);
    let evidence = report(root.path());
    assert_eq!(evidence["passed"], true);
    assert!(serde_json::to_string(&evidence).unwrap().contains("hook"));
    assert_sealed_evidence(&evidence);
    // Reject an unusable temporary parent without leaving snapshot debris.
    let not_directory = temporary.path().join("not-directory");
    fs::write(&not_directory, "not a directory").unwrap();
    let rejected = command(root.path())
        .env("TMPDIR", &not_directory)
        .args(["hook"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("create staged snapshot"));
    let rejected = command(root.path())
        .env("TMPDIR", temporary.path().join("missing"))
        .args(["hook"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr)
        .contains("resolve staged snapshot temporary directory"));
}

#[test]
fn compatibility_dispatch_retains_request_identity_and_shadow_failure() {
    let root = fixture();
    let input = root.path().join("request.json");
    let output = root.path().join("result.json");
    fs::write(
        &input,
        r#"{"schema_version":1,"all":true,"request_id":"GH94-compat"}"#,
    )
    .unwrap();
    let mut args = vec![
        "compat",
        "run",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ];
    let first = success(command(root.path()).args(&args).output().unwrap());
    assert!(String::from_utf8_lossy(&first.stdout).contains("GH94-compat"));
    let old = root.path().join("old.json");
    fs::write(&old, "{}").unwrap();
    args.extend(["--old-result", old.to_str().unwrap()]);
    let shadow = command(root.path()).args(&args).output().unwrap();
    assert!(!shadow.status.success());
    assert!(String::from_utf8_lossy(&shadow.stdout).contains("\"equivalent\": false"));
    let input = root.path().join("events.jsonl");
    let output = root.path().join("errors.md");
    fs::write(
        &input,
        "{\"level\":\"ERROR\",\"trace_id\":\"fixture\",\"fields\":{\"error\":\"root cause\"}}\n",
    )
    .unwrap();
    success(
        command(root.path())
            .args([
                "parse-logs",
                "--input",
                input.to_str().unwrap(),
                "--output",
                output.to_str().unwrap(),
            ])
            .output()
            .unwrap(),
    );
    assert!(fs::read_to_string(output).unwrap().contains("root cause"));
}

#[test]
fn explain_is_project_independent_and_rejects_unknown_codes() {
    let root = TempDir::new().unwrap();
    let binary = env!("CARGO_BIN_EXE_harness-gate");
    for json in [false, true] {
        let mut command = Command::new(binary);
        command.current_dir(root.path()).args([
            "--config",
            "missing.toml",
            "--color",
            "never",
            "explain",
            "QUALITY_BLOCKED",
        ]);
        if json {
            command.arg("--json");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{:?}", output);
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        if json {
            let value: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["code"], "QUALITY_BLOCKED");
            assert!(value["help"]
                .as_str()
                .unwrap()
                .contains("preserve required gates"));
        } else {
            assert!(text.contains("QUALITY_BLOCKED:") && text.contains("Next steps:"));
            assert!(!text.contains('\u{1b}'));
        }
    }
    let output = Command::new(binary)
        .current_dir(root.path())
        .args(["explain", "UNKNOWN_CODE"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("unknown machine failure code"));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn explain_cli_codes_preserves_errors_and_machine_output() {
    let root = TempDir::new().unwrap();
    let binary = env!("CARGO_BIN_EXE_harness-gate");
    for code in [
        "E1000", "E1101", "E1102", "E1103", "E1201", "E1202", "E1301", "E1302", "E1303", "E1304",
        "E1401", "E1402", "E1403", "E1404",
    ] {
        let output = Command::new(binary)
            .current_dir(root.path())
            .args(["explain", code, "--json"])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["code"], code);
        assert!(!value["title"].as_str().unwrap().is_empty());
        assert!(!value["help"].as_str().unwrap().is_empty());
        assert!(value["documentation"]
            .as_str()
            .unwrap()
            .ends_with(&format!("#{}", code.to_ascii_lowercase())));
    }
    let output = Command::new(binary)
        .current_dir(root.path())
        .args(["--color", "never", "explain", "E9999", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("ERROR [E1000]") && text.contains("help: harness-gate explain E1000"));
    assert!(!text.contains('\u{1b}'));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn configuration_failure_help_preserves_json_diagnostics() {
    let root = TempDir::new().unwrap();
    for json in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_harness-gate"));
        command
            .current_dir(root.path())
            .arg("--project-root")
            .arg(root.path())
            .args(["--color", "never", "config", "check"]);
        if json {
            command.args(["--format", "json"]);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(1));
        if json {
            let value: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert!(value["diagnostics"]
                .as_array()
                .is_some_and(|items| !items.is_empty()));
            assert!(output.stderr.is_empty());
        } else {
            let text = String::from_utf8(output.stderr).unwrap();
            assert!(
                text.contains("ERROR [E1000]") && text.contains("help: harness-gate explain E1000")
            );
            assert!(output.stdout.is_empty());
        }
    }
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn runtime_failure_terminal_context_matches_sealed_report() {
    for (color, service_failure) in [("never", false), ("always", false), ("never", true)] {
        let root = fixture();
        fs::write(
            root.path().join("probe.sh"),
            "echo expected-failure\nexit 7\n",
        )
        .unwrap();
        if service_failure {
            let flow = FLOW.replace("timeout_secs = 20", "timeout_secs = 20\nservices = ['fixture']")
                + "\n[services.fixture]\nkind = 'environment'\nsource_env = 'GH93_SERVICE_ENV'\ninject_env = 'PROBE_SERVICE'\n";
            fs::write(root.path().join(".harness-gate/flow.toml"), flow).unwrap();
        }
        let output = command(root.path())
            .args(["--color", color, "verify", "--all"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        let json = report(root.path());
        assert_eq!(json["passed"], false);
        assert_sealed_evidence(&json);
        let step = json["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|step| step["step_id"] == "probe")
            .unwrap();
        let code = if service_failure {
            "SERVICE_LEASE_FAILURE"
        } else {
            "STEP_FAILED"
        };
        assert_eq!(step["failure_code"], code);
        assert!(stderr.contains(&format!("error[{code}]")), "{stderr}");
        assert!(stderr.contains("= context: probe"), "{stderr}");
        assert!(
            stderr.contains(&format!("harness-gate explain {code}")),
            "{stderr}"
        );
        assert_eq!(stderr.contains('\u{1b}'), color == "always");
        assert_eq!(step["passed"], false);
        assert!(step.get("terminal_diagnostics").is_none());
    }
}

#[test]
fn successful_verification_does_not_emit_failure_diagnostics() {
    let root = fixture();
    let output = success(
        command(root.path())
            .args(["--color", "never", "verify", "--all"])
            .output()
            .unwrap(),
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("error["));
    assert_eq!(report(root.path())["passed"], true);
}

#[test]
fn standalone_audit_diagnostics_preserve_machine_output_and_publication_failure() {
    let root = fixture();
    let config_path = root.path().join(".harness-gate/audit.toml");
    let mut config = fs::read_to_string(&config_path).unwrap();
    config.push_str(
        r#"
[[hard_rules]]
name = "diagnostic fixture"
severity = "error"
paths = ["src"]
extensions = ["rs"]
patterns = ["forbidden_call"]
allowlist = []
exclude_patterns = []
"#,
    );
    fs::write(config_path, config).unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    let source = root.path().join("src/sample.rs");
    fs::write(&source, "fn sample() { forbidden_call(); }\n").unwrap();
    let failed = command(root.path()).args(["audit"]).output().unwrap();
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        stderr.contains("error[ARCHITECTURE_AUDIT_FAILURE]"),
        "{stderr}"
    );
    assert!(stderr.contains("harness-gate explain ARCHITECTURE_AUDIT_FAILURE"));
    let machine = command(root.path())
        .args(["audit", "--json"])
        .output()
        .unwrap();
    assert!(!machine.status.success());
    assert!(machine.stderr.is_empty());
    let _: Value = serde_json::from_slice(&machine.stdout).unwrap();
    fs::write(&source, "fn sample() {}\n").unwrap();
    let passed = success(command(root.path()).args(["audit"]).output().unwrap());
    assert!(passed.stderr.is_empty());
    fs::write(&source, "fn sample() { forbidden_call(); }\n").unwrap();
    let report = root
        .path()
        .join(".harness-gate/reports/review_context.json");
    fs::remove_file(&report).unwrap();
    fs::create_dir(&report).unwrap();
    let failed = command(root.path()).args(["audit"]).output().unwrap();
    assert!(!failed.status.success());
    assert!(!String::from_utf8_lossy(&failed.stderr).contains("error[ARCHITECTURE_AUDIT_FAILURE]"));
}

#[test]
fn secrets_json_emits_location_only_details_with_zero_plaintext_leakage() {
    let root = fixture();
    let ghp = ["gh", "p_abcdefghijklmnopqrstuvwxyz123456"].concat();
    let jwt_secret = ["JWT_", "SECRET=correct-horse-battery-staple"].concat();
    let mut payload = Vec::new();
    payload.extend_from_slice(b"\xff\xfe non-utf8 line 1\r\n");
    payload.extend_from_slice(format!("{ghp} {ghp}\r\n").as_bytes());
    payload.extend_from_slice(format!("{jwt_secret}\n").as_bytes());
    fs::write(root.path().join("creds.env"), &payload).unwrap();

    let output = command(root.path())
        .args(["secrets", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stderr.is_empty(),
        "secrets --json failure must keep stderr empty: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    let raw_stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!raw_stdout.contains(&ghp));
    assert!(!raw_stdout.contains("correct-horse-battery-staple"));

    let report: Value = serde_json::from_str(&raw_stdout).unwrap();
    assert_eq!(report["passed"], false);
    assert_eq!(report["findings"], serde_json::json!(["creds.env"]));
    assert_eq!(report["details_truncated"], false);
    assert_eq!(
        report["details"],
        serde_json::json!([
            { "file": "creds.env", "line": 2, "rule_id": "provider-token" },
            { "file": "creds.env", "line": 3, "rule_id": "named-secret" }
        ])
    );
}
