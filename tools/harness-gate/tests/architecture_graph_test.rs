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
        ctx.write_file(".harness-gate/.gitignore", "reports/\n");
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
            vec!["config", "core.autocrlf", "false"],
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

    // 3. #69 read-only findings normalize + SARIF export consumes the SAME immutable staged Core invocation cleanly.
    let staged_fail = f.ctx.run_harness_gate(&["verify", "--staged", "--json"]);
    assert_failure(&staged_fail);
    let staged_summary: Value = serde_json::from_str(&stdout_str(&staged_fail)).unwrap();
    assert_eq!(staged_summary["status"], "FAIL");
    let staged_projected = staged_summary["audit_violations"].as_array().unwrap();
    assert!(!staged_projected.is_empty(), "{staged_summary}");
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
    let native_findings: Vec<Value> = staged_projected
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

    // Cross-invocation mismatch: a second staged run on different staged content yields a new
    // report_sha256 & tree, so pairing run 1's bundle with run 2's Core report MUST be rejected!
    f.ctx
        .write_file("crates/app/src/lib.rs", "pub fn app() { /* rev 2 */ }\n");
    assert!(Command::new("git")
        .args(["add", "crates/app/src/lib.rs"])
        .current_dir(&f.ctx.project_root)
        .status()
        .unwrap()
        .success());
    let staged_fail_2 = f.ctx.run_harness_gate(&["verify", "--staged", "--json"]);
    assert_failure(&staged_fail_2);
    let staged_summary_2: Value = serde_json::from_str(&stdout_str(&staged_fail_2)).unwrap();
    let core_path_2 = f
        .ctx
        .project_root
        .join(".harness-gate/reports/invocations")
        .join(staged_summary_2["invocation_id"].as_str().unwrap())
        .join("test_result.json");
    assert_ne!(sha256_hex(&fs::read(&core_path_2).unwrap()), machine_sha);
    let cross_norm_path = f.ctx.project_root.join("cross-normalized.json");
    let cross_norm = f.ctx.run_harness_gate(&[
        "findings",
        "normalize",
        "--input",
        bundle_arg,
        "--report",
        core_path_2.to_str().unwrap(),
        "--output",
        cross_norm_path.to_str().unwrap(),
    ]);
    assert_failure(&cross_norm);
    assert!(!cross_norm_path.exists());

    // Verify the sealed machine result was not mutated after findings consumption.
    assert_eq!(sha256_hex(&fs::read(&core_path).unwrap()), machine_sha);
}

#[test]
fn fail_closed_matrix_rejects_drift_tamper_partial_bounds_excludes_and_staged_mismatch() {
    let f = WorkspaceFixture::new();
    // Matches the fixture Cargo.toml declarations: app -> domain and infra -> domain.
    let valid_edges = json!([
        {
            "from": "app",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/app/Cargo.toml", "start_line": 5, "end_line": 5}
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

    // 8. #205 diagnose --file: unrelated source edit stays bounded; ordinary member Cargo.toml
    //    edit (not Cargo.lock!) AND non-default graph fact edit expand with CONTROL_OR_LOCK_CHANGED.
    let mut f_diag = WorkspaceFixture::new();
    f_diag.graph_rel = "arch/workspace-graph.json".into();
    fs::create_dir_all(f_diag.ctx.project_root.join("arch")).unwrap();
    let diag_graph = f_diag.build_graph(json!([
        {
            "from": "app",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/app/Cargo.toml", "start_line": 5, "end_line": 5}
        },
        {
            "from": "infra",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/infra/Cargo.toml", "start_line": 5, "end_line": 5}
        }
    ]));
    f_diag.write_graph_and_audit(&diag_graph, false, &[], "");
    f_diag.init_git_commit();

    // 8a. Control: editing an unrelated app source file stays bounded to ["app"].
    f_diag
        .ctx
        .write_file("crates/app/src/lib.rs", "pub fn app() { /* bounded */ }\n");
    let diag_bounded =
        f_diag
            .ctx
            .run_harness_gate(&["diagnose", "--file", "crates/app/src/lib.rs", "--json"]);
    assert_success(&diag_bounded);
    let bounded_json: Value = serde_json::from_str(&stdout_str(&diag_bounded)).unwrap();
    assert_eq!(bounded_json["authoritative"], false);
    assert_eq!(bounded_json["status"], "bounded");
    assert_eq!(bounded_json["affected_components"], json!(["app"]));

    // 8b. Editing ordinary member crates/domain/Cargo.toml (not Cargo.lock!) triggers CONTROL_OR_LOCK_CHANGED.
    let orig_domain_toml = f_diag.ctx.read_file("crates/domain/Cargo.toml");
    f_diag.ctx.write_file(
        "crates/domain/Cargo.toml",
        &format!("{orig_domain_toml}# touched member manifest\n"),
    );
    let diag_member =
        f_diag
            .ctx
            .run_harness_gate(&["diagnose", "--file", "crates/app/src/lib.rs", "--json"]);
    assert_success(&diag_member);
    let member_json: Value = serde_json::from_str(&stdout_str(&diag_member)).unwrap();
    assert_eq!(member_json["status"], "expanded");
    assert!(member_json["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "CONTROL_OR_LOCK_CHANGED"));
    assert_eq!(
        member_json["affected_components"],
        json!(["app", "domain", "infra"])
    );

    // 8c. Restore member manifest, edit non-default-dir graph fact arch/workspace-graph.json -> expands!
    f_diag
        .ctx
        .write_file("crates/domain/Cargo.toml", &orig_domain_toml);
    let orig_graph = f_diag.ctx.read_file("arch/workspace-graph.json");
    f_diag
        .ctx
        .write_file("arch/workspace-graph.json", &format!("{orig_graph}\n"));
    let diag_graph_edit =
        f_diag
            .ctx
            .run_harness_gate(&["diagnose", "--file", "crates/app/src/lib.rs", "--json"]);
    assert_success(&diag_graph_edit);
    let graph_edit_json: Value = serde_json::from_str(&stdout_str(&diag_graph_edit)).unwrap();
    assert_eq!(graph_edit_json["status"], "expanded");
    assert!(graph_edit_json["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["code"] == "CONTROL_OR_LOCK_CHANGED"));
    assert_eq!(
        graph_edit_json["affected_components"],
        json!(["app", "domain", "infra"])
    );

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

    // Explicit empty `dependency_rules = []` must be rejected by runtime audit.
    let explicit_empty = r#"version = 2
dependency_rules = []
[engine]
ignore_filename = ".auditignore"
json_report_filename = "audit-report.json"
markdown_report_filename = "audit-report.md"
markdown_max_bytes = 65536
markdown_occurrences_per_rule = 20
"#;
    f.ctx.write_file(".harness-gate/audit.toml", explicit_empty);
    let out_empty = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out_empty);
    assert!(
        stderr_str(&out_empty).contains("empty `dependency_rules = []`"),
        "{}",
        stderr_str(&out_empty)
    );
}

#[test]
fn unbound_member_manifest_edge_source_producer_failure_and_schema_runtime_bounds_fail_closed() {
    // A1: Omitting a member Cargo.toml (crates/domain/Cargo.toml) from BOTH audit.toml source_inputs
    // and graph source_identity.inputs while keeping the `domain` node must fail closed in both
    // working-tree `audit` and `--staged` `hook` (prevents bypassing stale checks via unmonitored manifest).
    let mut f = WorkspaceFixture::new();
    f.source_inputs = vec![
        "Cargo.toml".into(),
        "Cargo.lock".into(),
        "crates/app/Cargo.toml".into(),
        "crates/infra/Cargo.toml".into(),
    ];
    let edges = json!([
        {
            "from": "app",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/app/Cargo.toml", "start_line": 5, "end_line": 5}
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
    let graph_missing_domain_input = f.build_graph(edges.clone());
    let graph_bytes = serde_json::to_vec_pretty(&graph_missing_domain_input).unwrap();
    let graph_sha = sha256_hex(&graph_bytes);
    fs::write(f.ctx.project_root.join(&f.graph_rel), &graph_bytes).unwrap();
    f.ctx.write_file(
        ".harness-gate/audit.toml",
        &format!(
            r#"version = 2
[engine]
ignore_filename = ".auditignore"
json_report_filename = "audit-report.json"
markdown_report_filename = "audit-report.md"
markdown_max_bytes = 65536
markdown_occurrences_per_rule = 20

[[dependency_rules]]
id = "workspace.layer-direction"
relation = "cargo-workspace-direct-normal/v1"
graph_path = "{graph_rel}"
expected_graph_sha256 = "{graph_sha}"
workspace_manifest = "Cargo.toml"
lockfile = "Cargo.lock"
source_inputs = ["Cargo.toml", "Cargo.lock", "crates/app/Cargo.toml", "crates/infra/Cargo.toml"]
allow_same_layer = false
forbid_cycles = true
suggestion = "Bind all member manifests."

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
            graph_rel = f.graph_rel,
        ),
    );
    f.init_git_commit();

    let out_wt = f.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out_wt);
    assert!(
        stderr_str(&out_wt).contains("is not bound in source_inputs"),
        "{}",
        stderr_str(&out_wt)
    );
    let out_hook = f.ctx.run_harness_gate(&["hook", "--json"]);
    assert_failure(&out_hook);

    // A1 (edge source): An edge declaring a source file not bound in source_inputs must fail closed.
    let f2 = WorkspaceFixture::new();
    let unbound_edge_graph = f2.build_graph(json!([
        {
            "from": "app",
            "to": "domain",
            "kind": "normal",
            "declared_name": "domain",
            "optional": false,
            "source": {"file": "crates/app/src/lib.rs", "start_line": 1, "end_line": 1}
        }
    ]));
    f2.write_graph_and_audit(&unbound_edge_graph, false, &[], "");
    let out_edge = f2.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out_edge);
    assert!(
        stderr_str(&out_edge).contains("edge source")
            && stderr_str(&out_edge).contains("is not bound in source_inputs"),
        "{}",
        stderr_str(&out_edge)
    );

    // A1 (controlled external producer failure/timeout chain + independent Core drift check):
    // Start with a valid bound DAG where all inputs, graph bytes, and pin stay unchanged.
    let f3 = WorkspaceFixture::new();
    let valid_graph = f3.build_graph(edges.clone());
    f3.write_graph_and_audit(&valid_graph, false, &[], "");
    assert_success(&f3.ctx.run_harness_gate(&["audit"]));

    // Guarantee (a): Controlled external orchestration chain must abort immediately when the
    // producer exits non-zero or times out, preventing consumer (`harness-gate audit`) launch
    // even when all inputs, leftover graph bytes, and pins remain completely unchanged.
    let chain_dir = tempfile::TempDir::new().unwrap();
    let consumer_sentinel = chain_dir.path().join("consumer-invoked.marker");
    let gate_bin = env!("CARGO_BIN_EXE_harness-gate");
    let run_controlled_chain = |producer_cmd: &str| {
        Command::new("sh")
            .env(
                "HARNESS_GATE_PRESETS_DIR",
                Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/preset-compat"),
            )
            .args([
                "-c",
                "sh -c \"$1\" && touch \"$2\" && \"$3\" audit --project-root \"$4\"",
                "--",
                producer_cmd,
                consumer_sentinel.to_str().unwrap(),
                gate_bin,
                f3.ctx.project_root.to_str().unwrap(),
            ])
            .current_dir(&f3.ctx.project_root)
            .output()
            .unwrap()
    };

    // Unchanged inputs/graph/pin + producer non-zero exit (7): chain aborts, consumer never starts.
    let chain_fail = run_controlled_chain("exit 7");
    assert_eq!(chain_fail.status.code(), Some(7));
    assert!(
        !consumer_sentinel.exists(),
        "consumer must not start when external producer fails"
    );

    // Unchanged inputs/graph/pin + real producer timeout (exit 124): chain aborts, consumer never starts.
    // Use POSIX sh background-process watchdog instead of GNU `timeout` (absent by default on macOS).
    let chain_timeout = run_controlled_chain(
        "sleep 5 & pid=$!; sleep 0.1; if kill -0 \"$pid\" 2>/dev/null; then kill \"$pid\" 2>/dev/null || true; wait \"$pid\" 2>/dev/null || true; exit 124; fi; wait \"$pid\"",
    );
    assert_eq!(chain_timeout.status.code(), Some(124));
    assert!(
        !consumer_sentinel.exists(),
        "consumer must not start when external producer times out"
    );

    // Positive control on the same chain: producer exit 0 invokes sentinel and audit succeeds.
    let chain_ok = run_controlled_chain("exit 0");
    assert_success(&chain_ok);
    assert!(
        consumer_sentinel.exists(),
        "positive control must prove the sentinel records consumer invocation"
    );

    // Guarantee (b): Independent Core consumption check. Even if an older graph remains on disk
    // with its old pin, modifying a bound source input triggers Core source_inputs SHA-256 drift.
    f3.ctx.write_file(
        "crates/domain/Cargo.toml",
        "[package]\nname = \"domain\"\nversion = \"0.1.0\"\n[dependencies]\ninfra = { path = \"../infra\" }\n",
    );
    let out_leftover = f3.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out_leftover);
    assert!(
        stderr_str(&out_leftover).contains("stale graph")
            && stderr_str(&out_leftover).contains("crates/domain/Cargo.toml"),
        "{}",
        stderr_str(&out_leftover)
    );

    // A2 (runtime bounds parity with schema): resolution.features 256 passes, 257 fails;
    // explicit JSON null on optional edge source fields fails runtime parsing.
    let f4 = WorkspaceFixture::new();
    let feats_256: Vec<String> = (0..256).map(|i| format!("f{i}")).collect();
    let feats_256_refs: Vec<&str> = feats_256.iter().map(String::as_str).collect();
    let mut g256 = f4.build_graph(edges.clone());
    g256["resolution"]["features"] = json!(feats_256);
    g256["resolution"]["options_digest"] = json!(options_digest(
        "cargo-workspace-direct-normal/v1",
        "Cargo.toml",
        "Cargo.lock",
        "x86_64-unknown-linux-gnu",
        &feats_256_refs,
        false,
        false,
        "normal",
    ));
    let feat_toml_256 = feats_256
        .iter()
        .map(|s| format!("{s:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let g256_bytes = serde_json::to_vec_pretty(&g256).unwrap();
    let g256_sha = sha256_hex(&g256_bytes);
    fs::write(f4.ctx.project_root.join(&f4.graph_rel), &g256_bytes).unwrap();
    let make_feat_audit = |sha: &str, feat_list: &str| {
        format!(
            r#"version = 2
[engine]
ignore_filename = ".auditignore"
json_report_filename = "audit-report.json"
markdown_report_filename = "audit-report.md"
markdown_max_bytes = 65536
markdown_occurrences_per_rule = 20

[[dependency_rules]]
id = "workspace.features-bound"
relation = "cargo-workspace-direct-normal/v1"
graph_path = ".harness-gate/dependency-graph.json"
expected_graph_sha256 = "{sha}"
workspace_manifest = "Cargo.toml"
lockfile = "Cargo.lock"
source_inputs = ["Cargo.toml", "Cargo.lock", "crates/app/Cargo.toml", "crates/domain/Cargo.toml", "crates/infra/Cargo.toml"]
allow_same_layer = false
forbid_cycles = true
suggestion = "Bound features."

[dependency_rules.resolution]
target = "x86_64-unknown-linux-gnu"
features = [{feat_list}]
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
"#
        )
    };
    f4.ctx.write_file(
        ".harness-gate/audit.toml",
        &make_feat_audit(&g256_sha, &feat_toml_256),
    );
    assert_success(&f4.ctx.run_harness_gate(&["audit"]));

    let feats_257: Vec<String> = (0..257).map(|i| format!("f{i}")).collect();
    let feats_257_refs: Vec<&str> = feats_257.iter().map(String::as_str).collect();
    let mut g257 = f4.build_graph(edges.clone());
    g257["resolution"]["features"] = json!(feats_257);
    g257["resolution"]["options_digest"] = json!(options_digest(
        "cargo-workspace-direct-normal/v1",
        "Cargo.toml",
        "Cargo.lock",
        "x86_64-unknown-linux-gnu",
        &feats_257_refs,
        false,
        false,
        "normal",
    ));
    let feat_toml_257 = feats_257
        .iter()
        .map(|s| format!("{s:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let g257_bytes = serde_json::to_vec_pretty(&g257).unwrap();
    let g257_sha = sha256_hex(&g257_bytes);
    fs::write(f4.ctx.project_root.join(&f4.graph_rel), &g257_bytes).unwrap();
    f4.ctx.write_file(
        ".harness-gate/audit.toml",
        &make_feat_audit(&g257_sha, &feat_toml_257),
    );
    let out_257 = f4.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out_257);
    assert!(
        stderr_str(&out_257).contains("resolution.features count 257 exceeds maximum 256"),
        "{}",
        stderr_str(&out_257)
    );

    // Explicit JSON null on optional edge source column fails closed at runtime too.
    let mut g_null = f4.build_graph(edges);
    g_null["edges"][0]["source"]["column_unit"] = Value::Null;
    f4.write_graph_and_audit(&g_null, false, &[], "");
    let out_null = f4.ctx.run_harness_gate(&["audit"]);
    assert_failure(&out_null);
    assert!(
        stderr_str(&out_null).contains("parse dependency graph"),
        "{}",
        stderr_str(&out_null)
    );
}
