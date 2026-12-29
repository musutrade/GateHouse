#![cfg(unix)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

const MAX_FRAME_BYTES: usize = 64 * 1024;

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn init_exec_project() -> TempDir {
    let dir = TempDir::new().unwrap();
    let init = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(dir.path())
        .args(["init", "--preset", "generic"])
        .output()
        .unwrap();
    assert!(init.status.success());
    let flow = r#"
version = 2
[project]
name = "mcp-exec-fixture"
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
program = "true"
args = []
cwd = "{root}"
log = "ok.log"
timeout_secs = 10
[[steps]]
id = "project.second"
label = "second step"
component = "project"
profiles = ["full"]
program = "true"
args = []
cwd = "{root}"
log = "second.log"
timeout_secs = 10
"#;
    fs::write(dir.path().join(".harness-gate/flow.toml"), flow).unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(dir.path().join("src/lib.rs"), "pub fn clean() {}\n").unwrap();
    for args in [
        ["init", "--quiet"].as_slice(),
        ["config", "user.name", "Test"].as_slice(),
        ["config", "user.email", "test@example.invalid"].as_slice(),
        ["add", "."].as_slice(),
        ["commit", "--quiet", "-m", "init"].as_slice(),
    ] {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .status()
            .unwrap();
        assert!(status.success(), "git {:?} failed", args);
    }
    dir
}

fn fetch_plan(root: &Path, profile: &str) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(root)
        .args(["verify", "--plan", "--all", "--profile", profile, "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify --plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn compute_plan_digest(
    workspace_root: &str,
    snapshot: &Value,
    allowed_tools: &[&str],
    profile: &str,
    scope_mode: &str,
    components: &[&str],
    execution_order: &[String],
    allowed_steps: &[&str],
    secrets_mode: &str,
) -> String {
    let mut sorted_tools = allowed_tools.to_vec();
    sorted_tools.sort_unstable();
    let mut sorted_components = components.to_vec();
    sorted_components.sort_unstable();
    let mut sorted_steps = allowed_steps.to_vec();
    sorted_steps.sort_unstable();
    let canonical = json!({
        "allowed_steps": sorted_steps,
        "allowed_tools": sorted_tools,
        "audit_sha256": snapshot["audit_sha256"],
        "components": sorted_components,
        "config_path": snapshot["config_path"],
        "configuration_digest": snapshot["configuration_digest"],
        "execution_order": execution_order,
        "flow_sha256": snapshot["flow_sha256"],
        "profile": profile,
        "quality_sha256": snapshot["quality_sha256"],
        "scope_mode": scope_mode,
        "secrets_mode": secrets_mode,
        "secrets_sha256": snapshot["secrets_sha256"],
        "workspace_root": workspace_root,
    });
    let encoded = serde_json::to_vec(&canonical).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(b"harness-gate/mcp-plan-binding/v1\0");
    hasher.update(&encoded);
    format!("{:x}", hasher.finalize())
}

fn build_grant(
    root: &Path,
    allowed_tools: &[&str],
    allowed_steps: &[&str],
    max_invocations: u32,
    expires_at: &str,
) -> Value {
    let canonical_root = root.canonicalize().unwrap();
    let root_str = canonical_root.to_string_lossy().into_owned();
    let plan_env = fetch_plan(&canonical_root, "full");
    let config_digest = plan_env["plan"]["configuration_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let execution_order: Vec<String> = plan_env["plan"]["execution_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let flow_sha = sha256_hex(&fs::read(canonical_root.join(".harness-gate/flow.toml")).unwrap());
    let audit_sha = sha256_hex(&fs::read(canonical_root.join(".harness-gate/audit.toml")).unwrap());
    let secrets_sha =
        sha256_hex(&fs::read(canonical_root.join(".harness-gate/secrets.toml")).unwrap());
    let quality_path = canonical_root.join(".harness-gate/quality.toml");
    let quality_sha = quality_path
        .is_file()
        .then(|| sha256_hex(&fs::read(&quality_path).unwrap()));
    let snapshot = json!({
        "config_path": ".harness-gate/flow.toml",
        "flow_sha256": flow_sha,
        "configuration_digest": config_digest,
        "audit_sha256": audit_sha,
        "secrets_sha256": secrets_sha,
        "quality_sha256": quality_sha,
    });
    let plan_digest = compute_plan_digest(
        &root_str,
        &snapshot,
        allowed_tools,
        "full",
        "all",
        &[],
        &execution_order,
        allowed_steps,
        "working-tree",
    );
    json!({
        "schema": "mcp-execution-grant/v1",
        "grant_id": "host-grant-001",
        "workspace_root": root_str,
        "config_snapshot": snapshot,
        "allowed_tools": allowed_tools,
        "plan_binding": {
            "profile": "full",
            "scope_mode": "all",
            "components": [],
            "execution_order": execution_order,
            "allowed_steps": allowed_steps,
            "secrets_mode": "working-tree",
            "plan_digest": plan_digest,
        },
        "expires_at": expires_at,
        "max_invocations": max_invocations,
    })
}

fn sign_grant(grant: &mut Value, signing_key: &SigningKey, key_id: &str) {
    let body = serde_json::to_vec(grant).unwrap();
    let mut payload = b"harness-gate/mcp-execution-grant/v1\0".to_vec();
    payload.extend_from_slice(&body);
    let sig = signing_key.sign(&payload);
    grant["signature"] = json!({
        "key_id": key_id,
        "signature": BASE64.encode(sig.to_bytes()),
    });
}

fn run_mcp_raw(root: &Path, mcp_args: &[&str], lines: &[String]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_harness-gate"));
    cmd.arg("--project-root")
        .arg(root)
        .arg("mcp")
        .args(mcp_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for line in lines {
            stdin.write_all(line.as_bytes()).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

fn parse_frames(output: &Output) -> Vec<Value> {
    assert!(
        output.status.success(),
        "mcp exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout");
    stdout
        .lines()
        .map(|line| {
            assert!(line.len() < MAX_FRAME_BYTES, "frame too large");
            assert!(!line.contains('\u{1b}'), "ANSI escape in MCP stdout");
            serde_json::from_str::<Value>(line).expect("pure JSON-RPC stdout line")
        })
        .collect()
}

#[test]
fn execution_tools_are_disabled_by_default_with_zero_side_effects() {
    let project = init_exec_project();
    let requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_verify","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"exec_step","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"exec_secrets","arguments":{}}}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"exec_audit","arguments":{}}}).to_string(),
    ];
    let output = run_mcp_raw(project.path(), &[], &requests);
    let frames = parse_frames(&output);
    assert_eq!(frames.len(), 5);
    assert_eq!(frames[0]["result"]["tools"].as_array().unwrap().len(), 5);
    for frame in frames.iter().take(5).skip(1) {
        assert_eq!(frame["error"]["code"], -32602);
        assert!(frame["error"]["message"]
            .as_str()
            .unwrap()
            .contains("disabled by default"));
    }
    assert!(!project.path().join(".harness-gate/reports").exists());
}

#[test]
fn signed_host_grant_executes_all_four_bound_tools_and_enforces_invocation_budget() {
    let project = init_exec_project();
    let host_dir = TempDir::new().unwrap();
    let signing_key = SigningKey::from_bytes(&[73u8; 32]);
    let mut grant = build_grant(
        project.path(),
        &["exec_verify", "exec_step", "exec_secrets", "exec_audit"],
        &["project.ok"],
        4,
        "2099-01-01T00:00:00Z",
    );
    sign_grant(&mut grant, &signing_key, "host-key-1");

    let grant_path = host_dir.path().join("grant.json");
    let key_path = host_dir.path().join("key.json");
    fs::write(&grant_path, serde_json::to_vec_pretty(&grant).unwrap()).unwrap();
    fs::write(
        &key_path,
        serde_json::to_vec_pretty(&json!({
            "key_id": "host-key-1",
            "public_key": BASE64.encode(signing_key.verifying_key().as_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();

    let plan_digest = grant["plan_binding"]["plan_digest"].as_str().unwrap();
    let config_sha = grant["config_snapshot"]["flow_sha256"].as_str().unwrap();
    let requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"host","version":"1"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"exec_verify","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"profile":"full","scope_mode":"all"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"exec_step","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"step_id":"project.ok"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"exec_secrets","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"mode":"working-tree"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"exec_audit","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha}}}).to_string(),
        // 5th invocation exceeds max_invocations=4 -> fail closed!
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"exec_audit","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha}}}).to_string(),
        // Unlisted step rejected before consuming budget
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"exec_step","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"step_id":"project.second"}}}).to_string(),
        // Forbidden shell / extra arg rejected with -32602
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"exec_verify","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"profile":"full","scope_mode":"all","shell":"sh -c id"}}}).to_string(),
    ];

    let output = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            grant_path.to_str().unwrap(),
            "--execution-trusted-key",
            key_path.to_str().unwrap(),
        ],
        &requests,
    );
    let frames = parse_frames(&output);
    assert_eq!(frames.len(), 9);
    assert!(frames[0]["result"]["instructions"]
        .as_str()
        .unwrap()
        .contains("Host-authorized"));
    assert_eq!(frames[1]["result"]["tools"].as_array().unwrap().len(), 9);
    // exec_verify passed
    assert_eq!(frames[2]["result"]["isError"], false);
    assert_eq!(
        frames[2]["result"]["structuredContent"]["result"]["passed"],
        true
    );
    // exec_step passed
    assert_eq!(frames[3]["result"]["isError"], false);
    assert_eq!(
        frames[3]["result"]["structuredContent"]["step_id"],
        "project.ok"
    );
    // exec_secrets passed
    assert_eq!(frames[4]["result"]["isError"], false);
    assert_eq!(frames[4]["result"]["structuredContent"]["passed"], true);
    // exec_audit passed
    assert_eq!(frames[5]["result"]["isError"], false);
    assert_eq!(frames[5]["result"]["structuredContent"]["passed"], true);
    // 5th invocation blocked by budget
    assert_eq!(frames[6]["result"]["isError"], true);
    assert_eq!(
        frames[6]["result"]["structuredContent"]["error"]["code"],
        "AUTH_INVALID"
    );
    // Unlisted step & extra shell param rejected
    assert_eq!(frames[7]["error"]["code"], -32602);
    assert_eq!(frames[8]["error"]["code"], -32602);
}

#[test]
fn rejects_mutated_config_or_plan_toctou_and_untrusted_paths_and_symlinks() {
    let project = init_exec_project();
    let host_dir = TempDir::new().unwrap();
    let grant = build_grant(
        project.path(),
        &["exec_verify", "exec_audit"],
        &[],
        5,
        "2099-01-01T00:00:00Z",
    );

    // 1. Grant placed INSIDE untrusted workspace must be rejected!
    let inside_grant = project.path().join(".harness-gate/grant.json");
    fs::write(&inside_grant, serde_json::to_vec(&grant).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            inside_grant.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("outside the untrusted workspace"));
    fs::remove_file(&inside_grant).unwrap();

    // 2. Symlink grant file must be rejected!
    let real_grant = host_dir.path().join("grant.json");
    fs::write(&real_grant, serde_json::to_vec(&grant).unwrap()).unwrap();
    let link_grant = host_dir.path().join("grant-link.json");
    symlink(&real_grant, &link_grant).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            link_grant.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("symbolic link"));

    // 3. Symlink workspace root must be rejected!
    let link_root = host_dir.path().join("repo-link");
    symlink(project.path(), &link_root).unwrap();
    let out = run_mcp_raw(
        &link_root,
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            real_grant.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("symbolic link"));

    // 4. Expired grant rejected!
    let expired_grant = build_grant(
        project.path(),
        &["exec_audit"],
        &[],
        2,
        "2020-01-01T00:00:00Z",
    );
    let expired_path = host_dir.path().join("expired.json");
    fs::write(&expired_path, serde_json::to_vec(&expired_grant).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            expired_path.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("expired"));

    // 5. Mutated config after grant issuance fails closed!
    let orig_flow = fs::read_to_string(project.path().join(".harness-gate/flow.toml")).unwrap();
    fs::write(
        project.path().join(".harness-gate/flow.toml"),
        format!("{orig_flow}\n# mutated\n"),
    )
    .unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            real_grant.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("mutated after authorization"));
    fs::write(project.path().join(".harness-gate/flow.toml"), &orig_flow).unwrap();

    // 6. Signed grant without --execution-trusted-key fails closed!
    let mut signed = grant.clone();
    sign_grant(&mut signed, &SigningKey::from_bytes(&[9u8; 32]), "k1");
    let signed_path = host_dir.path().join("signed.json");
    fs::write(&signed_path, serde_json::to_vec(&signed).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            signed_path.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--execution-trusted-key"));
}

#[test]
fn rejects_forbidden_tools_escalation_installers_and_post_exec_config_mutation() {
    let project = init_exec_project();
    let host_dir = TempDir::new().unwrap();

    // 1. Forbidden tool name in grant (shell / cleanup / baseline_update) rejected!
    let mut bad_tool_grant = build_grant(
        project.path(),
        &["exec_audit"],
        &[],
        2,
        "2099-01-01T00:00:00Z",
    );
    bad_tool_grant["allowed_tools"] = json!(["shell"]);
    let bad_tool_path = host_dir.path().join("bad-tool.json");
    fs::write(&bad_tool_path, serde_json::to_vec(&bad_tool_grant).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            bad_tool_path.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("forbidden"));

    // 2. Privilege escalation binary (`sudo`) in flow.toml rejected even with matching host grant!
    let flow_path = project.path().join(".harness-gate/flow.toml");
    let orig_flow = fs::read_to_string(&flow_path).unwrap();
    let esc_flow = orig_flow.replace("program = \"true\"", "program = \"sudo\"");
    fs::write(&flow_path, &esc_flow).unwrap();
    let esc_grant = build_grant(
        project.path(),
        &["exec_verify"],
        &[],
        2,
        "2099-01-01T00:00:00Z",
    );
    let esc_path = host_dir.path().join("esc-grant.json");
    fs::write(&esc_path, serde_json::to_vec(&esc_grant).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            esc_path.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("privilege escalation"));

    // 3. Implicit network installer (`curl`) rejected even with matching host grant!
    let net_flow = orig_flow.replace("program = \"true\"", "program = \"curl\"");
    fs::write(&flow_path, &net_flow).unwrap();
    let net_grant = build_grant(
        project.path(),
        &["exec_verify"],
        &[],
        2,
        "2099-01-01T00:00:00Z",
    );
    let net_path = host_dir.path().join("net-grant.json");
    fs::write(&net_path, serde_json::to_vec(&net_grant).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            net_path.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("installer prohibited"));

    // 4. Post-exec config mutation: step that mutates flow.toml during exec_step must fail closed!
    let mutator = project.path().join("mutate.py");
    fs::write(
        &mutator,
        "from pathlib import Path\np = Path('.harness-gate/flow.toml')\np.write_text(p.read_text() + '\\n# tampered\\n')\n",
    )
    .unwrap();
    let mut_flow = orig_flow.replace(
        "program = \"true\"\nargs = []",
        "program = \"python3\"\nargs = [\"mutate.py\"]",
    );
    fs::write(&flow_path, &mut_flow).unwrap();
    let mut_grant = build_grant(
        project.path(),
        &["exec_step"],
        &["project.ok"],
        2,
        "2099-01-01T00:00:00Z",
    );
    let mut_path = host_dir.path().join("mut-grant.json");
    fs::write(&mut_path, serde_json::to_vec(&mut_grant).unwrap()).unwrap();
    let plan_digest = mut_grant["plan_binding"]["plan_digest"].as_str().unwrap();
    let config_sha = mut_grant["config_snapshot"]["flow_sha256"]
        .as_str()
        .unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            mut_path.to_str().unwrap(),
        ],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_step","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"step_id":"project.ok"}}}).to_string(),
        ],
    );
    let frames = parse_frames(&out);
    assert_eq!(frames[0]["result"]["isError"], true);
    assert_eq!(
        frames[0]["result"]["structuredContent"]["error"]["code"],
        "CONFIG_MUTATED_DURING_EXEC"
    );

    // Confirm PathBuf import used for workspace checks
    let _unused: PathBuf = mut_path;
}

#[test]
fn detects_secret_and_audit_findings_and_rejects_mismatched_call_bindings() {
    let project = init_exec_project();
    let host_dir = TempDir::new().unwrap();
    // Add a synthetic secret and an audit rule violation
    let synthetic = format!(
        "API_KEY=\"{}\"\n",
        "ghp_1234567890abcdef1234567890abcdef1234"
    );
    fs::write(project.path().join("src/secret.txt"), &synthetic).unwrap();
    let audit_path = project.path().join(".harness-gate/audit.toml");
    let existing_audit = fs::read_to_string(&audit_path).unwrap();
    fs::write(
        &audit_path,
        format!(
            r#"{existing_audit}
[[hard_rules]]
name = "forbid-marker"
severity = "blocker"
paths = ["src"]
extensions = ["rs"]
patterns = ["forbidden_marker"]
"#
        ),
    )
    .unwrap();
    fs::write(
        project.path().join("src/lib.rs"),
        "pub fn forbidden_marker() {}\n",
    )
    .unwrap();

    let grant = build_grant(
        project.path(),
        &["exec_verify", "exec_secrets", "exec_audit"],
        &[],
        6,
        "2099-01-01T00:00:00Z",
    );
    let grant_path = host_dir.path().join("grant-findings.json");
    fs::write(&grant_path, serde_json::to_vec(&grant).unwrap()).unwrap();
    let plan_digest = grant["plan_binding"]["plan_digest"].as_str().unwrap();
    let config_sha = grant["config_snapshot"]["flow_sha256"].as_str().unwrap();

    let requests = vec![
        // Mismatched grant_id, config_sha256, plan_digest, profile, tail_lines, secrets mode -> -32602
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec_audit","arguments":{"grant_id":"wrong","plan_digest":plan_digest,"config_sha256":config_sha}}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_audit","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":"0".repeat(64)}}}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"exec_audit","arguments":{"grant_id":"host-grant-001","plan_digest":"0".repeat(64),"config_sha256":config_sha}}}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"exec_verify","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"profile":"hook","scope_mode":"all"}}}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"exec_verify","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"profile":"full","scope_mode":"all","failure_tail_lines":99}}}).to_string(),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"exec_secrets","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"mode":"staged"}}}).to_string(),
        // Unauthorized tool (exec_step not in allowed_tools)
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"exec_step","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"step_id":"project.ok"}}}).to_string(),
        // Real exec_secrets catches synthetic secret without leaking its value
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"exec_secrets","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha,"mode":"working-tree"}}}).to_string(),
        // Real exec_audit catches blocker violation
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"exec_audit","arguments":{"grant_id":"host-grant-001","plan_digest":plan_digest,"config_sha256":config_sha}}}).to_string(),
    ];

    let output = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            grant_path.to_str().unwrap(),
        ],
        &requests,
    );
    let raw_stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        !raw_stdout.contains("ghp_1234567890abcdef1234567890abcdef1234"),
        "secret value leaked into MCP stdout"
    );
    let frames = parse_frames(&output);
    assert_eq!(frames.len(), 9);
    for frame in frames.iter().take(7) {
        assert_eq!(frame["error"]["code"], -32602);
    }
    assert_eq!(frames[7]["result"]["isError"], true);
    assert_eq!(frames[7]["result"]["structuredContent"]["passed"], false);
    assert_eq!(frames[8]["result"]["isError"], true);
    assert_eq!(frames[8]["result"]["structuredContent"]["blocker_count"], 1);
}

#[test]
fn rejects_exec_step_grant_bound_to_non_default_profile_and_checks_transitive_deps() {
    let project = init_exec_project();
    let host_dir = TempDir::new().unwrap();
    let canonical_root = project.path().canonicalize().unwrap();
    let root_str = canonical_root.to_string_lossy().into_owned();
    let hook_plan = fetch_plan(&canonical_root, "hook");
    let config_digest = hook_plan["plan"]["configuration_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let execution_order: Vec<String> = hook_plan["plan"]["execution_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let snapshot = json!({
        "config_path": ".harness-gate/flow.toml",
        "flow_sha256": sha256_hex(&fs::read(canonical_root.join(".harness-gate/flow.toml")).unwrap()),
        "configuration_digest": config_digest,
        "audit_sha256": sha256_hex(&fs::read(canonical_root.join(".harness-gate/audit.toml")).unwrap()),
        "secrets_sha256": sha256_hex(&fs::read(canonical_root.join(".harness-gate/secrets.toml")).unwrap()),
        "quality_sha256": Value::Null,
    });
    let plan_digest = compute_plan_digest(
        &root_str,
        &snapshot,
        &["exec_step"],
        "hook",
        "all",
        &[],
        &execution_order,
        &["project.ok"],
        "working-tree",
    );
    let grant = json!({
        "schema": "mcp-execution-grant/v1",
        "grant_id": "hook-step-grant",
        "workspace_root": root_str,
        "config_snapshot": snapshot,
        "allowed_tools": ["exec_step"],
        "plan_binding": {
            "profile": "hook",
            "scope_mode": "all",
            "components": [],
            "execution_order": execution_order,
            "allowed_steps": ["project.ok"],
            "secrets_mode": "working-tree",
            "plan_digest": plan_digest,
        },
        "expires_at": "2099-01-01T00:00:00Z",
        "max_invocations": 2,
    });
    let grant_path = host_dir.path().join("hook-step-grant.json");
    fs::write(&grant_path, serde_json::to_vec(&grant).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            grant_path.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("project.default_profile"),
        "expected default_profile binding rejection, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Transitive depends_on using forbidden wrapper (`env`) must be rejected!
    let flow_path = project.path().join(".harness-gate/flow.toml");
    let orig = fs::read_to_string(&flow_path).unwrap();
    let dep_flow = orig
        .replace(
            "id = \"project.ok\"\nlabel = \"ok step\"\ncomponent = \"project\"\nprofiles = [\"full\", \"hook\"]\nprogram = \"true\"",
            "id = \"project.ok\"\nlabel = \"ok step\"\ncomponent = \"project\"\nprofiles = [\"full\", \"hook\"]\nprogram = \"env\"",
        )
        .replace(
            "id = \"project.second\"",
            "id = \"project.second\"\ndepends_on = [\"project.ok\"]",
        );
    fs::write(&flow_path, &dep_flow).unwrap();
    let dep_grant = build_grant(
        project.path(),
        &["exec_step"],
        &["project.second"],
        2,
        "2099-01-01T00:00:00Z",
    );
    let dep_grant_path = host_dir.path().join("dep-grant.json");
    fs::write(&dep_grant_path, serde_json::to_vec(&dep_grant).unwrap()).unwrap();
    let out = run_mcp_raw(
        project.path(),
        &[
            "--allow-authorized-exec",
            "--execution-grant",
            dep_grant_path.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("command wrapper prohibited"),
        "expected wrapper rejection on transitive dependency, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
