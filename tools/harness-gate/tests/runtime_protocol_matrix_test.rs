//! Runtime protocol cross-generation non-downgrade, read-only capture/probe
//! mutation refusal, and recovery boundary CLI integration tests (#216).
//!
//! Inventory-to-source synchronization for `docs/runtime-protocol-inventory.json`
//! is enforced by `tools/quality/docs_consistency.py` (`runtime_protocol_inventory_failures`)
//! so Rust tests remain self-contained inside trimmed `SNAPSHOT_PATHS` archives.

use serde_json::json;

#[test]
fn runtime_protocol_live_constants_preserve_generation_separation() {
    let v1 = serde_json::to_value(gatehouse_runtime_protocol::Protocol::V1).unwrap();
    let v2 = serde_json::to_value(gatehouse_runtime_protocol::v2::Protocol::V2).unwrap();
    let v3 = serde_json::to_value(gatehouse_runtime_protocol::v3::Protocol::V3).unwrap();
    assert_eq!(v1, json!("gate-runtime/v1"));
    assert_eq!(v2, json!("gate-runtime/v2"));
    assert_eq!(v3, json!("gate-runtime/v3"));
    assert_eq!(
        gatehouse_runtime_protocol::lifecycle::wire::PROTOCOL,
        "gate-runtime/lifecycle-v1"
    );
    assert_eq!(
        gatehouse_runtime_protocol::lifecycle_v2::profile::PROTOCOL,
        "gate-runtime/lifecycle-v2"
    );
    assert_eq!(
        gatehouse_runtime_protocol::lifecycle_v2::profile::PRODUCT,
        "podman-lifecycle"
    );
    assert_eq!(
        gatehouse_runtime_protocol::lifecycle_v2::profile::VERSION,
        "0.2.0"
    );
    assert_ne!(
        gatehouse_runtime_protocol::lifecycle::wire::PROTOCOL,
        gatehouse_runtime_protocol::lifecycle_v2::profile::PROTOCOL
    );
}

#[cfg(target_os = "linux")]
mod linux_cli_matrix {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn sha256(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn protected_root(prefix: &str) -> (tempfile::TempDir, PathBuf) {
        let home = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in(home)
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let canonical = fs::canonicalize(dir.path()).unwrap();
        (dir, canonical)
    }

    #[test]
    fn cli_v1_probe_rejects_remove_capability_and_v2_or_lifecycle_hosts() {
        let (_dir, root) = protected_root("gh216-cli-v1-");
        let python = Command::new("python3")
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .unwrap();
        assert!(python.status.success());
        let python = String::from_utf8(python.stdout).unwrap().trim().to_owned();

        let adapter = root.join("adapter.py");
        let dispatched = root.join("dispatched");
        let script = format!(
            "#!{python}\nimport json,sys\nopen({disp},'w').write('1')\nreq=json.load(sys.stdin)\nresp={{'binding':req['binding'],'operation':req['operation'],'outcome':{{'capabilities':{{'supported':['inspect','remove']}}}}}}\nsys.stdout.write(json.dumps(resp))\n",
            disp = serde_json::to_string(&dispatched).unwrap()
        );
        write_mode(&adapter, script.as_bytes(), 0o755);
        let digest = sha256(&fs::read(&adapter).unwrap());

        let request = json!({
            "binding": {
                "protocol": "gate-runtime/v1",
                "adapter_sha256": digest,
                "adapter_version": "1.0.0",
                "invocation": "inv-1",
                "operation_key": "op-1",
                "generation": "gen-1",
                "namespace": {
                    "engine": "docker",
                    "endpoint": "unix:///run/docker.sock",
                    "context": "ctx-1",
                    "principal": "uid:1000",
                    "rootless": true,
                    "scope": "scope-1"
                }
            },
            "operation": "capabilities"
        });
        let req_path = root.join("request.json");
        write_mode(&req_path, &serde_json::to_vec(&request).unwrap(), 0o600);

        let host_path = root.join("host.json");
        write_mode(
            &host_path,
            &serde_json::to_vec(&json!({
                "schema": "gate-runtime-host/v1",
                "executable": adapter,
                "cwd": root,
                "expected": request,
                "timeout_ms": 5000
            }))
            .unwrap(),
            0o600,
        );

        let out = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .args(["adapter", "runtime-probe", "--request"])
            .arg(&req_path)
            .arg("--trusted-host")
            .arg(&host_path)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("does not authorize removal capability"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(dispatched.exists());
    }

    #[test]
    fn cli_podman_capture_rejects_lifecycle_v1_host_and_missing_trust_flag() {
        let (_dir, root) = protected_root("gh216-cli-podman-cap-");
        let init = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&root)
            .args(["init", "--preset", "generic"])
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");

        let host_dir = root.join(".harness-gate/runtime/podman-capture-v1");
        fs::create_dir_all(&host_dir).unwrap();
        fs::set_permissions(
            root.join(".harness-gate/runtime"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        fs::set_permissions(&host_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Plant a lifecycle-v1 host schema in exact Podman struct field order at
        // the capture host path: must fail closed at the schema gate.
        let host_path = host_dir.join("host.json");
        let lifecycle_host = format!(
            r#"{{"schema":"gate-runtime/lifecycle-host-v1","installation_path":"/nonexistent/installation.json","installation_sha256":"{}","config_path":"/nonexistent/config.json","config_sha256":"{}"}}"#,
            "a".repeat(64),
            "b".repeat(64)
        );
        write_mode(&host_path, lifecycle_host.as_bytes(), 0o600);

        let image_id = "a".repeat(64);
        // 1. Missing --trust-host fails before reading host.json.
        let missing_trust = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&root)
            .args([
                "podman-capture",
                "--image-id",
                &image_id,
                "--name",
                "cap-test",
            ])
            .output()
            .unwrap();
        assert!(!missing_trust.status.success());
        assert!(missing_trust.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&missing_trust.stderr).contains("--trust-host"),
            "{}",
            String::from_utf8_lossy(&missing_trust.stderr)
        );

        // 2. With --trust-host, lifecycle-v1 host schema is rejected by VerifiedPodmanInstallation.
        let wrong_schema = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&root)
            .args([
                "podman-capture",
                "--trust-host",
                "--image-id",
                &image_id,
                "--name",
                "cap-test",
            ])
            .output()
            .unwrap();
        assert!(!wrong_schema.status.success());
        assert!(wrong_schema.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&wrong_schema.stderr).contains("Podman host schema required"),
            "{}",
            String::from_utf8_lossy(&wrong_schema.stderr)
        );
    }

    #[test]
    fn cli_lifecycle_cleanup_rejects_zero_fence_and_podman_capture_host() {
        let (_dir, root) = protected_root("gh216-cli-lc-cleanup-");
        let init = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&root)
            .args(["init", "--preset", "generic"])
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");

        // Write a Podman capture-v1 host file and configure it as lifecycle_host.
        let capture_host = root.join("podman-capture-host.json");
        let capture_bytes = serde_json::to_vec(&json!({
            "schema": "gate-runtime/podman-host-v1",
            "installation_path": root.join("inst.json"),
            "installation_sha256": "a".repeat(64),
            "config_path": root.join("cfg.json"),
            "config_sha256": "b".repeat(64)
        }))
        .unwrap();
        write_mode(&capture_host, &capture_bytes, 0o600);

        let flow_path = root.join(".harness-gate/flow.toml");
        let mut flow = fs::read_to_string(&flow_path).unwrap();
        flow.push_str(&format!(
            r#"
[services.db]
kind = "docker"
runtime = "podman"
image = "postgres:16"
lifecycle_host = {:?}
inject_env = "DATABASE_URL"
startup_timeout_secs = 10
container_port = 5432
environment = {{}}
healthcheck = ["pg_isready"]
connection = "postgres://127.0.0.1:{{host_port}}/test"
"#,
            capture_host.to_string_lossy()
        ));
        fs::write(&flow_path, flow).unwrap();

        // 1. Fence 0 must be rejected.
        let zero_fence = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&root)
            .args([
                "lifecycle-cleanup",
                "--service",
                "db",
                "--fence",
                "0",
                "--lease-invocation",
                "11111111111111111111111111111111",
            ])
            .output()
            .unwrap();
        assert!(!zero_fence.status.success());
        assert!(
            String::from_utf8_lossy(&zero_fence.stderr).contains("nonzero exact fence"),
            "{}",
            String::from_utf8_lossy(&zero_fence.stderr)
        );

        // 2. Fence 1 with a read-only podman-host-v1 must be rejected as unsupported lifecycle host.
        let capture_as_lifecycle = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&root)
            .args([
                "lifecycle-cleanup",
                "--service",
                "db",
                "--fence",
                "1",
                "--lease-invocation",
                "11111111111111111111111111111111",
            ])
            .output()
            .unwrap();
        assert!(!capture_as_lifecycle.status.success());
        assert!(capture_as_lifecycle.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&capture_as_lifecycle.stderr)
                .contains("unsupported lifecycle host"),
            "{}",
            String::from_utf8_lossy(&capture_as_lifecycle.stderr)
        );
    }
}
