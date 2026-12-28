#[allow(dead_code)]
mod common;

use common::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::Command;

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

#[allow(clippy::too_many_arguments)]
fn options_digest(
    relation: &str,
    workspace_manifest: &str,
    lockfile: &str,
    target: &str,
    features: &[&str],
    no_default_features: bool,
    all_features: bool,
    dependency_kind: &str,
) -> String {
    let mut sorted: Vec<&str> = features.to_vec();
    sorted.sort();
    let payload = json!({
        "relation": relation,
        "workspace_manifest": workspace_manifest,
        "lockfile": lockfile,
        "target": target,
        "features": sorted,
        "no_default_features": no_default_features,
        "all_features": all_features,
        "dependency_kind": dependency_kind,
    });
    sha256_hex(&serde_json::to_vec(&payload).unwrap())
}

struct WorkspaceFixture {
    ctx: TestContext,
    graph_rel: String,
    source_inputs: Vec<String>,
}

impl WorkspaceFixture {
    fn new() -> Self {
        let ctx = TestContext::new();
        ctx.write_file(
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/app\", \"crates/domain\", \"crates/infra\"]\n",
        );
        ctx.write_file("Cargo.lock", "version = 3\n[[package]]\nname = \"app\"\n");
        ctx.write_file(
            "crates/app/Cargo.toml",
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\ndomain = { path = \"../domain\" }\n",
        );
        ctx.write_file(
            "crates/domain/Cargo.toml",
            "[package]\nname = \"domain\"\nversion = \"0.1.0\"\n[dependencies]\n",
        );
        ctx.write_file(
            "crates/infra/Cargo.toml",
            "[package]\nname = \"infra\"\nversion = \"0.1.0\"\n[dependencies]\ndomain = { path = \"../domain\" }\n",
        );
        ctx.write_file("crates/app/src/lib.rs", "pub fn app() {}\n");
        ctx.write_file("crates/domain/src/lib.rs", "pub fn domain() {}\n");
        ctx.write_file("crates/infra/src/lib.rs", "pub fn infra() {}\n");
        ctx.write_file(
            ".harness-gate/flow.toml",
            r#"version = 2
[project]
name = "dep-graph-demo"
default_profile = "full"
hook_profile = "hook"

[paths]
reports = ".harness-gate/reports"
audit_config = ".harness-gate/audit.toml"
secrets_config = ".harness-gate/secrets.toml"

[scope]
unmatched = "all"

[[scope.rules]]
patterns = ["crates/app/**"]
components = ["app"]

[[scope.rules]]
patterns = ["crates/domain/**"]
components = ["domain"]

[[scope.rules]]
patterns = ["crates/infra/**"]
components = ["infra"]

[[steps]]
id = "app.check"
label = "app check"
component = "app"
profiles = ["full", "hook"]
program = "git"
args = ["--version"]
cwd = "{root}"
log = "app.log"
timeout_secs = 20

[[steps]]
id = "domain.check"
label = "domain check"
component = "domain"
profiles = ["full", "hook"]
program = "git"
args = ["--version"]
cwd = "{root}"
log = "domain.log"
timeout_secs = 20

[[steps]]
id = "infra.check"
label = "infra check"
component = "infra"
profiles = ["full", "hook"]
program = "git"
args = ["--version"]
cwd = "{root}"
log = "infra.log"
timeout_secs = 20
"#,
        );
        ctx.write_file(
            ".harness-gate/secrets.toml",
            include_str!("../presets/default.secrets.toml"),
        );
        Self {
            ctx,
            graph_rel: ".harness-gate/dependency-graph.json".into(),
            source_inputs: vec![
                "Cargo.toml".into(),
                "Cargo.lock".into(),
                "crates/app/Cargo.toml".into(),
                "crates/domain/Cargo.toml".into(),
                "crates/infra/Cargo.toml".into(),
            ],
        }
    }

    fn build_graph(&self, edges: Value) -> Value {
        let inputs: Vec<Value> = self
            .source_inputs
            .iter()
            .map(|p| {
                let bytes = fs::read(self.ctx.project_root.join(p)).unwrap();
                json!({"path": p, "sha256": sha256_hex(&bytes)})
            })
            .collect();
        let opt_digest = options_digest(
            "cargo-workspace-direct-normal/v1",
            "Cargo.toml",
            "Cargo.lock",
            "x86_64-unknown-linux-gnu",
            &[],
            false,
            false,
            "normal",
        );
        json!({
            "schema": "dependency-graph/v1",
            "relation": "cargo-workspace-direct-normal/v1",
            "generator": {"name": "cargo-metadata-fixture", "version": "1.0.0"},
            "source_identity": {
                "workspace_manifest": "Cargo.toml",
                "lockfile": "Cargo.lock",
                "inputs": inputs,
            },
            "resolution": {
                "target": "x86_64-unknown-linux-gnu",
                "features": [],
                "no_default_features": false,
                "all_features": false,
                "dependency_kind": "normal",
                "options_digest": opt_digest,
            },
            "status": "complete",
            "complete": true,
            "expected_members": ["app", "domain", "infra"],
            "resolved_members": ["app", "domain", "infra"],
            "unresolved": [],
            "nodes": [
                {"id": "app", "manifest_path": "crates/app/Cargo.toml", "version": "0.1.0"},
                {"id": "domain", "manifest_path": "crates/domain/Cargo.toml", "version": "0.1.0"},
                {"id": "infra", "manifest_path": "crates/infra/Cargo.toml", "version": "0.1.0"},
            ],
            "edges": edges,
        })
    }

    fn write_graph_and_audit(
        &self,
        graph: &Value,
        allow_same_layer: bool,
        extra_exclude: &[&str],
        extra_rule_toml: &str,
    ) -> String {
        let graph_bytes = serde_json::to_vec_pretty(graph).unwrap();
        let graph_sha = sha256_hex(&graph_bytes);
        fs::write(self.ctx.project_root.join(&self.graph_rel), &graph_bytes).unwrap();
        let excludes = extra_exclude
            .iter()
            .map(|e| format!("{e:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        let audit_toml = format!(
            r#"version = 2

[engine]
ignore_filename = ".auditignore"
json_report_filename = "audit-report.json"
markdown_report_filename = "audit-report.md"
markdown_max_bytes = 65536
markdown_occurrences_per_rule = 20

[paths]
exclude = [{excludes}]

[[dependency_rules]]
id = "workspace.layer-direction"
relation = "cargo-workspace-direct-normal/v1"
graph_path = "{graph_rel}"
expected_graph_sha256 = "{graph_sha}"
workspace_manifest = "Cargo.toml"
lockfile = "Cargo.lock"
source_inputs = ["Cargo.toml", "Cargo.lock", "crates/app/Cargo.toml", "crates/domain/Cargo.toml", "crates/infra/Cargo.toml"]
allow_same_layer = {allow_same_layer}
forbid_cycles = true
suggestion = "Depend downward only: app -> domain, infra -> domain."
{extra_rule_toml}
[dependency_rules.resolution]
target = "x86_64-unknown-linux-gnu"
features = []
no_default_features = false
all_features = false
dependency_kind = "normal"

[dependency_rules.member_layers]
app = "app"
domain = "domain"
infra = "infra"

[[dependency_rules.allowed_edges]]
from = "app"
to = "domain"

[[dependency_rules.allowed_edges]]
from = "infra"
to = "domain"
"#,
            graph_rel = self.graph_rel,
        );
        self.ctx.write_file(".harness-gate/audit.toml", &audit_toml);
        graph_sha
    }

    fn init_git_commit(&self) {
        let root = &self.ctx.project_root;
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap()
            .success());
        for args in [
            vec!["config", "user.name", "Test"],
            vec!["config", "user.email", "test@example.com"],
            vec!["add", "."],
            vec!["commit", "-q", "-m", "initial"],
        ] {
            assert!(Command::new("git")
                .args(&args)
                .current_dir(root)
                .status()
                .unwrap()
                .success());
        }
    }
}

#[test]
fn valid_dag_permutation_invariance_same_layer_and_exact_bounds_pass() {
    let f = WorkspaceFixture::new();
    let edges_ab = json!([
        {
            "from": "app",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/app/Cargo.toml", "start_line": 5, "end_line": 5, "column_unit": "utf8-byte"}
        },
        {
            "from": "infra",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/infra/Cargo.toml", "start_line": 5, "end_line": 5}
        }
    ]);
    let graph = f.build_graph(edges_ab.clone());
    let raw_len = serde_json::to_vec_pretty(&graph).unwrap().len();
    // Exact upper bounds: max_nodes == 3, max_edges == 2, max_graph_bytes == raw_len.
    f.write_graph_and_audit(
        &graph,
        false,
        &[],
        &format!("max_nodes = 3\nmax_edges = 2\nmax_graph_bytes = {raw_len}\n"),
    );
    f.init_git_commit();

    let out = f.ctx.run_harness_gate(&["audit", "--json"]);
    assert_success(&out);
    let report: Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(report["summary"]["total_violations"], 0);
    assert_eq!(
        report["arch_violations"][0]["rule"],
        "workspace.layer-direction"
    );
    assert_eq!(report["arch_violations"][0]["count"], 0);

    // Reversed edge order produces identical summary and passes.
    let edges_ba = json!([edges_ab[1].clone(), edges_ab[0].clone()]);
    let graph_ba = f.build_graph(edges_ba);
    f.write_graph_and_audit(&graph_ba, false, &[], "");
    let out_ba = f.ctx.run_harness_gate(&["audit", "--json"]);
    assert_success(&out_ba);
    let report_ba: Value = serde_json::from_str(&stdout_str(&out_ba)).unwrap();
    assert_eq!(report_ba["summary"], report["summary"]);

    // Verify --all --json succeeds with valid DAG.
    let verify_ok = f.ctx.run_harness_gate(&["verify", "--all", "--json"]);
    assert_success(&verify_ok);
    let summary_ok: Value = serde_json::from_str(&stdout_str(&verify_ok)).unwrap();
    assert_eq!(summary_ok["status"], "PASS");
    assert_eq!(summary_ok["audit_violations"].as_array().unwrap().len(), 0);
}

#[test]
fn disallowed_edge_cycle_and_self_loop_block_audit_verify_summary_and_findings() {
    let f = WorkspaceFixture::new();
    let bad_edges = json!([
        {
            "from": "domain",
            "to": "infra",
            "kind": "normal",
            "declared_name": "infra",
            "optional": false,
            "source": {"file": "crates/domain/Cargo.toml", "start_line": 4, "end_line": 4}
        },
        {
            "from": "infra",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/infra/Cargo.toml", "start_line": 5, "end_line": 5}
        },
        {
            "from": "app",
            "to": "app",
            "kind": "normal",
            "declared_name": "app",
            "optional": false,
            "source": {"file": "crates/app/Cargo.toml", "start_line": 5, "end_line": 5}
        }
    ]);
    let graph = f.build_graph(bad_edges);
    f.write_graph_and_audit(&graph, false, &[], "");
    f.init_git_commit();

    // 1. CLI audit --json reports disallowed reverse edge + self-loop + cycle in arch_violations.
    let out = f.ctx.run_harness_gate(&["audit", "--json"]);
    assert_failure(&out);
    let report: Value = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(report["summary"]["total_violations"], 3);
    let arch = &report["arch_violations"][0];
    assert_eq!(arch["rule"], "workspace.layer-direction");
    assert_eq!(arch["count"], 3);
    let texts: Vec<&str> = arch["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["content"].as_str().unwrap())
        .collect();
    assert!(
        texts.iter().any(|t| t.contains("disallowed dependency")),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("self-loop dependency forbidden")),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("dependency cycle forbidden: domain -> infra -> domain")),
        "{texts:?}"
    );

    // 2. verify --all --json fails with ARCHITECTURE_AUDIT_FAILURE and projects #204 audit_violations!
    let verify_fail = f.ctx.run_harness_gate(&["verify", "--all", "--json"]);
    assert_failure(&verify_fail);
    let summary: Value = serde_json::from_str(&stdout_str(&verify_fail)).unwrap();
    assert_eq!(summary["status"], "FAIL");
    assert_eq!(summary["evidence_complete"], true);
    assert!(summary["failure_codes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "ARCHITECTURE_AUDIT_FAILURE"));
    let projected = summary["audit_violations"].as_array().unwrap();
    assert!(!projected.is_empty(), "{summary}");
    assert!(projected
        .iter()
        .all(|v| v["rule"] == "workspace.layer-direction"));
    assert!(projected.iter().all(|v| v["severity"] == "arch"));

    // 3. #69 read-only findings normalize + SARIF export consumes an immutable staged Core report cleanly.
    let staged_fail = f.ctx.run_harness_gate(&["verify", "--staged", "--json"]);
    assert_failure(&staged_fail);
    let staged_summary: Value = serde_json::from_str(&stdout_str(&staged_fail)).unwrap();
    assert_eq!(staged_summary["status"], "FAIL");
    let inv_dir = Path::new(staged_summary["invocation_id"].as_str().unwrap());
    let report_dir = f
        .ctx
        .project_root
        .join(".harness-gate/reports/invocations")
        .join(inv_dir);
    let core_path = report_dir.join("test_result.json");
    let machine_bytes = fs::read(&core_path).unwrap();
    let machine_sha = sha256_hex(&machine_bytes);
    let head_commit = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&f.ctx.project_root)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    let head_tree = String::from_utf8(
        Command::new("git")
            .args(["rev-parse", "HEAD^{tree}"])
            .current_dir(&f.ctx.project_root)
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    let native_findings: Vec<Value> = projected
        .iter()
        .map(|v| {
            json!({
                "rule": v["rule"],
                "anchor": format!("{}:{}", v["file"].as_str().unwrap(), v["line"]),
                "severity": "error",
                "message": "structural dependency violation",
                "locations": [{
                    "path": v["file"],
                    "line": v["line"],
                    "end_line": v["line"]
                }]
            })
        })
        .collect();
    let bundle_path = f.ctx.project_root.join("findings-bundle.json");
    let bundle = json!({
        "schema_version": "harness-findings/1",
        "context": {
            "repository": "demo/dep-graph",
            "commit": head_commit,
            "tree": head_tree,
            "series": "dep-graph/1"
        },
        "report_sha256": machine_sha,
        "sources": [{
            "format": "native/1",
            "measurement_id": "audit-graph-1",
            "complete": true,
            "document": {
                "schema_version": "native/1",
                "tool": "harness-gate-audit",
                "tool_version": env!("CARGO_PKG_VERSION"),
                "findings": native_findings
            }
        }]
    });
    fs::write(&bundle_path, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();
    let core_arg = core_path.to_str().unwrap();
    let bundle_arg = bundle_path.to_str().unwrap();
    let norm_path = f.ctx.project_root.join("normalized-findings.json");
    let norm_arg = norm_path.to_str().unwrap();
    let norm_out = f.ctx.run_harness_gate(&[
        "findings",
        "normalize",
        "--input",
        bundle_arg,
        "--report",
        core_arg,
        "--output",
        norm_arg,
    ]);
    assert_success(&norm_out);
    let normalized: Value = serde_json::from_slice(&fs::read(&norm_path).unwrap()).unwrap();
    assert_eq!(normalized["core_status"], "FAIL");
    assert_eq!(
        normalized["findings"][0]["rule"],
        "workspace.layer-direction"
    );

    let sarif_path = f.ctx.project_root.join("findings.sarif");
    let sarif_arg = sarif_path.to_str().unwrap();
    let sarif_out = f.ctx.run_harness_gate(&[
        "findings", "export", "--input", norm_arg, "--output", sarif_arg,
    ]);
    assert_success(&sarif_out);
    let sarif: Value = serde_json::from_slice(&fs::read(&sarif_path).unwrap()).unwrap();
    assert_eq!(
        sarif["runs"][0]["results"][0]["ruleId"],
        "workspace.layer-direction"
    );
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");

    // Incomplete or wrong-identity findings bundle is rejected and leaves sealed Core report untouched.
    let mut bad_bundle = bundle.clone();
    bad_bundle["sources"][0]["complete"] = json!(false);
    let bad_bundle_path = f.ctx.project_root.join("bad-findings-bundle.json");
    let bad_norm_path = f.ctx.project_root.join("bad-normalized.json");
    fs::write(
        &bad_bundle_path,
        serde_json::to_vec_pretty(&bad_bundle).unwrap(),
    )
    .unwrap();
    let bad_norm = f.ctx.run_harness_gate(&[
        "findings",
        "normalize",
        "--input",
        bad_bundle_path.to_str().unwrap(),
        "--report",
        core_arg,
        "--output",
        bad_norm_path.to_str().unwrap(),
    ]);
    assert_failure(&bad_norm);
    assert!(!bad_norm_path.exists());
    // Verify the sealed machine result was not mutated after findings consumption.
    assert_eq!(sha256_hex(&fs::read(&core_path).unwrap()), machine_sha);
}

#[test]
fn fail_closed_matrix_rejects_drift_tamper_partial_bounds_excludes_and_staged_mismatch() {
    let f = WorkspaceFixture::new();
    let valid_edges = json!([{
        "from": "app",
        "to": "domain",
        "kind": "normal",
        "declared_name": "domain",
        "optional": false,
        "source": {"file": "crates/app/Cargo.toml", "start_line": 5, "end_line": 5}
    }]);
    let base_graph = f.build_graph(valid_edges);
    f.write_graph_and_audit(&base_graph, false, &[], "");
    f.init_git_commit();
    assert_success(&f.ctx.run_harness_gate(&["audit"]));

    // 1. Tampered self-proclaimed-complete graph (SHA mismatch) fails closed!
    let mut tampered = base_graph.clone();
    tampered["edges"] = json!([]);
    fs::write(
        f.ctx.project_root.join(&f.graph_rel),
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("digest mismatch"),
        "{}",
        stderr_str(&out)
    );

    // 2. Partial / unresolved graph fails closed even when SHA matches expected_graph_sha256!
    let mut partial = base_graph.clone();
    partial["complete"] = json!(false);
    partial["status"] = json!("incomplete");
    partial["unresolved"] = json!([{"member": "infra", "reason": "cargo metadata timeout"}]);
    f.write_graph_and_audit(&partial, false, &[], "");
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("incomplete or unresolved"),
        "{}",
        stderr_str(&out)
    );

    // 3. Resolution drift fails closed!
    let mut drifted_res = base_graph.clone();
    drifted_res["resolution"]["target"] = json!("aarch64-apple-darwin");
    f.write_graph_and_audit(&drifted_res, false, &[], "");
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("resolution options drifted"),
        "{}",
        stderr_str(&out)
    );

    // 4. Unknown edge endpoint fails closed!
    let mut bad_endpoint = base_graph.clone();
    bad_endpoint["edges"][0]["to"] = json!("ghost");
    f.write_graph_and_audit(&bad_endpoint, false, &[], "");
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("unknown endpoint"),
        "{}",
        stderr_str(&out)
    );

    // 5. Bounds exceeded (max_nodes = 2 < 3, max_graph_bytes = 64) fail closed!
    f.write_graph_and_audit(&base_graph, false, &[], "max_nodes = 2\n");
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("node count"),
        "{}",
        stderr_str(&out)
    );

    f.write_graph_and_audit(&base_graph, false, &[], "max_graph_bytes = 64\n");
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("exceeds maximum size"),
        "{}",
        stderr_str(&out)
    );

    // 6. GH-196 paths.exclude coverage conflict fails closed rather than dropping edges!
    f.write_graph_and_audit(&base_graph, false, &["crates/infra"], "");
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("coverage conflict"),
        "{}",
        stderr_str(&out)
    );

    // 7. Source/lockfile drift fails closed!
    f.write_graph_and_audit(&base_graph, false, &[], "");
    assert_success(&f.ctx.run_harness_gate(&["audit"]));
    f.ctx.write_file(
        "Cargo.lock",
        "version = 3\n[[package]]\nname = \"app\"\n# drifted\n",
    );
    let out = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out);
    assert!(
        stderr_str(&out).contains("stale graph"),
        "{}",
        stderr_str(&out)
    );

    // 8. #205 diagnose --file expands when declared dependency_rules source input (Cargo.toml) changes!
    let diag = f
        .ctx
        .run_harness_gate(&["diagnose", "--file", "crates/app/src/lib.rs", "--json"]);
    assert_success(&diag);
    let diag_json: Value = serde_json::from_str(&stdout_str(&diag)).unwrap();
    assert_eq!(diag_json["authoritative"], false);
    assert_eq!(diag_json["status"], "expanded");

    // 9. Staged hook evaluates against the staged snapshot (un-staged Cargo.lock drift does not break clean staged commit, while staged Cargo.lock drift DOES fail hook!).
    let hook_clean = f.ctx.run_harness_gate(&["hook", "--json"]);
    assert_success(&hook_clean);
    let hook_json: Value = serde_json::from_str(&stdout_str(&hook_clean)).unwrap();
    assert_eq!(hook_json["status"], "PASS");

    assert!(Command::new("git")
        .args(["add", "Cargo.lock"])
        .current_dir(&f.ctx.project_root)
        .status()
        .unwrap()
        .success());
    let hook_drifted = f.ctx.run_harness_gate(&["hook", "--json"]);
    assert_failure(&hook_drifted);
}

#[test]
fn same_layer_toggle_and_single_node_and_config_rejections() {
    let f = WorkspaceFixture::new();
    let same_layer_edge = json!([{
        "from": "app",
        "to": "infra",
        "kind": "normal",
        "declared_name": "infra",
        "optional": false,
        "source": {"file": "crates/app/Cargo.toml", "start_line": 5, "end_line": 5}
    }]);
    let graph = f.build_graph(same_layer_edge);
    let graph_bytes = serde_json::to_vec_pretty(&graph).unwrap();
    let graph_sha = sha256_hex(&graph_bytes);
    fs::write(f.ctx.project_root.join(&f.graph_rel), &graph_bytes).unwrap();

    // Put app and infra in the same "service" layer, test allow_same_layer = false vs true.
    for allow in [false, true] {
        let audit_toml = format!(
            r#"version = 2
[engine]
ignore_filename = ".auditignore"
json_report_filename = "audit-report.json"
markdown_report_filename = "audit-report.md"
markdown_max_bytes = 65536
markdown_occurrences_per_rule = 20

[[dependency_rules]]
id = "workspace.same-layer"
relation = "cargo-workspace-direct-normal/v1"
graph_path = ".harness-gate/dependency-graph.json"
expected_graph_sha256 = "{graph_sha}"
workspace_manifest = "Cargo.toml"
lockfile = "Cargo.lock"
source_inputs = ["Cargo.toml", "Cargo.lock", "crates/app/Cargo.toml", "crates/domain/Cargo.toml", "crates/infra/Cargo.toml"]
allow_same_layer = {allow}
forbid_cycles = true
suggestion = "Adjust same-layer policy."

[dependency_rules.resolution]
target = "x86_64-unknown-linux-gnu"
features = []
no_default_features = false
all_features = false
dependency_kind = "normal"

[dependency_rules.member_layers]
app = "service"
infra = "service"
domain = "domain"

[[dependency_rules.allowed_edges]]
from = "service"
to = "domain"
"#
        );
        f.ctx.write_file(".harness-gate/audit.toml", &audit_toml);
        let out = f.ctx.run_harness_gate(&["audit", "--json"]);
        if allow {
            assert_success(&out);
        } else {
            assert_failure(&out);
            let report: Value = serde_json::from_str(&stdout_str(&out)).unwrap();
            assert_eq!(report["summary"]["total_violations"], 1);
        }
    }

    // Invalid config mutations must fail closed (forbid_cycles=false, wildcard layer, unsupported relation, non-normal kind).
    let base_valid = f.ctx.read_file(".harness-gate/audit.toml");
    for (from, to, needle) in [
        (
            "forbid_cycles = true",
            "forbid_cycles = false",
            "forbid_cycles",
        ),
        (
            "relation = \"cargo-workspace-direct-normal/v1\"",
            "relation = \"cargo-v99\"",
            "unsupported relation",
        ),
        (
            "dependency_kind = \"normal\"",
            "dependency_kind = \"dev\"",
            "unsupported dependency_kind",
        ),
        ("from = \"service\"", "from = \"*\"", "wildcard"),
    ] {
        f.ctx
            .write_file(".harness-gate/audit.toml", &base_valid.replace(from, to));
        let out = f.ctx.run_harness_gate(&["audit"]);
        assert_failure(&out);
        assert!(
            stderr_str(&out).contains(needle),
            "expected {needle} in {}",
            stderr_str(&out)
        );
    }
}
