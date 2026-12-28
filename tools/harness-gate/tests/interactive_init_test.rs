use std::process::Command;
#[test]
fn interactive_requires_terminal_and_rejects_explicit_preset() {
    let root = tempfile::tempdir().unwrap();
    for (args, message) in [
        (
            vec!["init", "--interactive"],
            "requires terminal input and stderr",
        ),
        (
            vec!["init", "--interactive", "--preset", "generic"],
            "cannot be used with",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(root.path())
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(message));
        assert!(!root.path().join(".harness-gate").exists());
    }
}

#[test]
fn explicit_project_name_validates_before_writing() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("not-created");
    for name in ["", "UPPER", "bad/name", " bad", "bad ", "bad\nname"] {
        let output = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&target)
            .args(["init", "--project-name", name])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{name:?}");
        assert!(!target.exists());
    }
    for name in ["q", "7.valid_id-", "a"] {
        let target = root.path().join(format!("project space {name}"));
        assert!(Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&target)
            .args(["init", "--preset", "generic", "--project-name", name])
            .output()
            .unwrap()
            .status
            .success());
        let repeated = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&target)
            .args(["init", "--force", "--project-name", name])
            .output()
            .unwrap();
        assert!(repeated.status.success());
        let guidance = String::from_utf8(repeated.stdout).unwrap();
        assert!(guidance
            .lines()
            .any(|line| line == "  harness-gate config check"));
        assert!(!guidance.contains("--project-root"));
        assert!(guidance.contains(
            &target
                .canonicalize()
                .unwrap()
                .display()
                .to_string()
                .escape_debug()
                .to_string()
        ));
        let source = std::fs::read_to_string(target.join(".harness-gate/flow.toml")).unwrap();
        let config: toml::Value = toml::from_str(&source).unwrap();
        assert_eq!(config["project"]["name"].as_str(), Some(name));
        assert!(Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&target)
            .args(["config", "check"])
            .output()
            .unwrap()
            .status
            .success());
    }
}
#[cfg(unix)]
mod terminal {
    use super::*;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::{Child, Stdio};
    use std::time::{Duration, Instant};
    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn terminals() -> (fs::File, fs::File) {
        let (mut master, mut slave) = (-1, -1);
        // SAFETY: openpty receives valid writable descriptor pointers; optional
        // name, terminal settings and window size pointers are null defaults.
        let result = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: successful openpty returned two owned, distinct descriptors.
        let (master, slave) =
            unsafe { (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave)) };
        // SAFETY: master is a live owned descriptor and F_SETFL takes an integer
        // flag argument. Nonblocking reads keep the test deadline enforceable.
        assert_ne!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            -1
        );
        (master, slave)
    }

    fn run(root: &std::path::Path, answer: &[u8], force: bool) -> bool {
        run_named(root, answer, force, None)
    }

    fn run_named(root: &std::path::Path, answer: &[u8], force: bool, name: Option<&str>) -> bool {
        run_catalog(root, answer, force, name, None)
    }

    fn run_catalog(
        root: &std::path::Path,
        answer: &[u8],
        force: bool,
        name: Option<&str>,
        catalog: Option<&std::path::Path>,
    ) -> bool {
        run_catalog_options(root, answer, force, name, catalog, false)
    }

    fn run_catalog_options(
        root: &std::path::Path,
        answer: &[u8],
        force: bool,
        name: Option<&str>,
        catalog: Option<&std::path::Path>,
        execution_only: bool,
    ) -> bool {
        let (mut master, slave) = terminals();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_harness-gate"));
        cmd.arg("--project-root")
            .arg(root)
            .args(["init", "--interactive"]);
        if let Some(name) = name {
            cmd.args(["--project-name", name]);
        }
        if let Some(catalog) = catalog {
            cmd.arg("--presets-dir").arg(catalog);
        }
        if execution_only {
            cmd.arg("--execution-only");
        }
        if force {
            cmd.arg("--force");
        }
        let mut child = ChildGuard(
            cmd.stdin(slave.try_clone().unwrap())
                .stderr(slave)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut output = Vec::new();
        let mut sent = false;
        loop {
            assert!(
                Instant::now() < deadline,
                "{}",
                String::from_utf8_lossy(&output)
            );
            let mut buffer = [0; 4096];
            match master.read(&mut buffer) {
                Ok(n) => output.extend_from_slice(&buffer[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.raw_os_error() == Some(libc::EIO) => {}
                Err(e) => panic!("{e}"),
            }
            if !sent && String::from_utf8_lossy(&output).contains("Preset number") {
                master.write_all(answer).unwrap();
                sent = true;
            }
            if let Some(status) = child.0.try_wait().unwrap() {
                if !status.success() {
                    let mut stdout = String::new();
                    child
                        .0
                        .stdout
                        .take()
                        .unwrap()
                        .read_to_string(&mut stdout)
                        .unwrap();
                    assert!(stdout.is_empty(), "unexpected success guidance: {stdout}");
                }
                return status.success();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    #[test]
    fn terminal_init_confirmation_cancel_and_overwrite_boundary() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("not-created");
        for answer in [b"q\n".as_slice(), b"0\nq\n", b"0\n\x04", b"1\nUPPER\n\x04"] {
            assert!(!run(&missing, answer, false));
            assert!(!missing.exists());
        }
        for answer in [
            b"q\n".as_slice(),
            b"1\n\nn\n",
            b"\x04",
            b"1\n\x04",
            b"2\ny\n\x04",
        ] {
            assert!(!run(root.path(), answer, false));
            assert!(!root.path().join(".harness-gate").exists());
        }
        assert!(!run(root.path(), b"1\nUPPER\n\x04", false));
        assert!(!root.path().join(".harness-gate").exists());
        assert!(run(
            root.path(),
            b"0\nunknown\nd\n1\nUPPER\nchosen-name\ny\n",
            false
        ));
        let checked = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(root.path())
            .args(["config", "check"])
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );
        let path = root.path().join(".harness-gate/flow.toml");
        let source = fs::read_to_string(&path).unwrap();
        let value: toml::Value = toml::from_str(&source).unwrap();
        assert_eq!(value["version"].as_integer(), Some(2));
        assert_eq!(value["project"]["name"].as_str(), Some("chosen-name"));
        fs::write(&path, format!("{source}\n# preserve\n")).unwrap();
        assert!(!run(root.path(), b"1\n\ny\n", false));
        assert!(fs::read_to_string(&path).unwrap().contains("# preserve"));
        assert!(!run(root.path(), b"1\n\nn\n", true));
        assert!(fs::read_to_string(&path).unwrap().contains("# preserve"));
        assert!(run(root.path(), b"1\n\ny\n", true));
        assert!(!fs::read_to_string(&path).unwrap().contains("# preserve"));
    }
    #[test]
    fn explicit_name_is_an_editable_interactive_default() {
        for (answer, expected) in [
            (b"1\n\ny\n".as_slice(), "flag-default"),
            (b"1\nq\ny\n", "q"),
        ] {
            let root = tempfile::tempdir().unwrap();
            assert!(run_named(root.path(), answer, false, Some("flag-default")));
            let source = fs::read_to_string(root.path().join(".harness-gate/flow.toml")).unwrap();
            let config: toml::Value = toml::from_str(&source).unwrap();
            assert_eq!(config["project"]["name"].as_str(), Some(expected));
        }
    }
    #[test]
    fn catalog_suggestion_is_explicit_overridable_and_cancellable() {
        let catalog = tempfile::tempdir().unwrap();
        fs::write(
            catalog.path().join("flow.toml"),
            include_str!("../presets/generic.flow.toml")
                .replace("Git whitespace check", "Catalog-selected checks"),
        )
        .unwrap();
        fs::write(catalog.path().join("catalog.json"), r#"{"schema":"harness-preset-catalog/v2","presets":{"custom":{"description":"Owner-reviewed checks","flow":"flow.toml","detect_files":["Cargo.toml"]}},"packs":{}}"#).unwrap();
        for (answer, expected) in [
            (b"d\n\ny\n".as_slice(), Some("Catalog-selected checks")),
            (b"1\n\ny\n", Some("Git whitespace check")),
            (b"\n", None),
            (b"q\n", None),
            (b"\x04", None),
        ] {
            let project = tempfile::tempdir().unwrap();
            fs::write(
                project.path().join("Cargo.toml"),
                "contents are not evaluated",
            )
            .unwrap();
            assert_eq!(
                run_catalog(project.path(), answer, false, None, Some(catalog.path())),
                expected.is_some()
            );
            let path = project.path().join(".harness-gate/flow.toml");
            if let Some(expected) = expected {
                let config: toml::Value =
                    toml::from_str(&fs::read_to_string(path).unwrap()).unwrap();
                assert_eq!(config["steps"][0]["label"].as_str(), Some(expected));
                assert!(Command::new(env!("CARGO_BIN_EXE_harness-gate"))
                    .arg("--project-root")
                    .arg(project.path())
                    .args(["config", "check"])
                    .output()
                    .unwrap()
                    .status
                    .success());
            } else {
                assert!(!path.exists());
            }
        }
        let project = tempfile::tempdir().unwrap();
        assert!(!run_catalog(
            project.path(),
            b"d\n\x04",
            false,
            None,
            Some(catalog.path())
        ));
        assert!(!project.path().join(".harness-gate").exists());
    }

    #[test]
    fn interactive_execution_only_confirm_and_cancel_omits_quality_files_c1() {
        let compat =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/preset-compat");
        let cancelled = tempfile::tempdir().unwrap();
        assert!(!run_catalog_options(
            cancelled.path(),
            b"2\n\nn\n",
            false,
            None,
            Some(&compat),
            true,
        ));
        assert!(!cancelled.path().join(".harness-gate").exists());

        let confirmed = tempfile::tempdir().unwrap();
        assert!(run_catalog_options(
            confirmed.path(),
            b"2\n\ny\n",
            false,
            None,
            Some(&compat),
            true,
        ));
        assert!(confirmed.path().join(".harness-gate/flow.toml").is_file());
        assert!(confirmed.path().join(".harness-gate/audit.toml").is_file());
        assert!(confirmed
            .path()
            .join(".harness-gate/secrets.toml")
            .is_file());
        assert!(confirmed.path().join(".harness-gate/.gitignore").is_file());
        assert!(!confirmed.path().join(".harness-gate/quality.toml").exists());
        assert!(!confirmed.path().join(".harness-gate/QUALITY.md").exists());
        assert!(!confirmed.path().join(".harness-gate/packs").exists());
    }
}

#[cfg(unix)]
#[test]
fn initialization_guidance_escapes_paths_and_does_not_execute_declared_commands() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace
        .path()
        .join("project space;$(touch injected)\n\u{1b}[2J");
    let catalog = workspace.path().join("catalog");
    std::fs::create_dir(&catalog).unwrap();
    let flow = include_str!("../presets/generic.flow.toml")
        .replace("program = \"git\"", "program = \"touch\"")
        .replace(
            "args = [\"diff\", \"--check\"]",
            "args = [\"executed-marker\"]",
        )
        .replace("args = [\"--version\"]", "args = [\"executed-marker\"]");
    std::fs::write(catalog.join("flow.toml"), flow).unwrap();
    std::fs::write(catalog.join("catalog.json"), r#"{"schema":"harness-preset-catalog/v1","presets":{"custom":{"description":"Explicit test commands","flow":"flow.toml"}},"packs":{}}"#).unwrap();
    let init = || {
        Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(&root)
            .args(["init", "--preset", "custom", "--presets-dir"])
            .arg(&catalog)
            .output()
            .unwrap()
    };
    let output = init();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains('\u{1b}'));
    assert!(stdout.contains("\\n\\u{1b}[2J"));
    assert!(!stdout.contains("--project-root"));
    for command in [
        "  harness-gate config check",
        "  harness-gate doctor",
        "  harness-gate verify --plan --all",
    ] {
        assert!(stdout.lines().any(|line| line == command));
    }
    assert!(stdout.contains("Execute the declared dependency checks"));
    assert!(!root.join("executed-marker").exists());
    assert!(!workspace.path().join("injected").exists());
    assert!(Command::new("git")
        .args(["init", "--quiet"])
        .arg(&root)
        .output()
        .unwrap()
        .status
        .success());
    for args in [vec!["config", "check"], vec!["verify", "--plan", "--all"]] {
        let result = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .current_dir(&root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    assert!(!root.join("executed-marker").exists());
    assert!(!root.join(".harness-gate/reports").exists());
    let denied = init();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
}

#[cfg(unix)]
#[test]
fn execution_only_init_omits_quality_protects_existing_quality_and_runs_flow_only_verify() {
    let catalog = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/preset-compat");
    let binary = env!("CARGO_BIN_EXE_harness-gate");

    // 1. External preset with recipe + --execution-only writes ONLY the 4 execution files
    //    and preserves an existing .harness-gate/.gitignore.
    let project = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(project.path().join(".harness-gate")).unwrap();
    std::fs::write(
        project.path().join(".harness-gate/.gitignore"),
        "# custom ignore\nreports/\n",
    )
    .unwrap();
    let out = Command::new(binary)
        .arg("--project-root")
        .arg(project.path())
        .args([
            "init",
            "--preset",
            "rust-api",
            "--execution-only",
            "--presets-dir",
        ])
        .arg(&catalog)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Execution-only (flow-only) mode"));
    assert!(stdout.contains("does not establish quality PASS"));
    assert!(project.path().join(".harness-gate/flow.toml").is_file());
    assert!(project.path().join(".harness-gate/audit.toml").is_file());
    assert!(project.path().join(".harness-gate/secrets.toml").is_file());
    assert_eq!(
        std::fs::read_to_string(project.path().join(".harness-gate/.gitignore")).unwrap(),
        "# custom ignore\nreports/\n"
    );
    assert!(!project.path().join(".harness-gate/quality.toml").exists());
    assert!(!project.path().join(".harness-gate/QUALITY.md").exists());
    assert!(!project.path().join(".harness-gate/packs").exists());

    // 2. config check and verify --plan --all succeed on execution-only project.
    for args in [
        vec!["config", "check"],
        vec!["verify", "--plan", "--all", "--json"],
    ] {
        let res = Command::new(binary)
            .arg("--project-root")
            .arg(project.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            res.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    // 3. Flow-only generic project runs full verify --all --json cleanly and reports
    //    quality.enabled=false / not_configured while disk machine-result omits quality.
    let generic_repo = tempfile::tempdir().unwrap();
    let init_g = Command::new(binary)
        .arg("--project-root")
        .arg(generic_repo.path())
        .args(["init", "--preset", "generic", "--execution-only"])
        .output()
        .unwrap();
    assert!(init_g.status.success());
    for git_args in [
        &["init", "--quiet"][..],
        &["config", "user.name", "Init Test"],
        &["config", "user.email", "init@example.invalid"],
        &["config", "commit.gpgsign", "false"],
        &["add", "."],
        &["commit", "--quiet", "-m", "init"],
    ] {
        assert!(Command::new("git")
            .args(git_args)
            .current_dir(generic_repo.path())
            .output()
            .unwrap()
            .status
            .success());
    }
    let verify_json = Command::new(binary)
        .arg("--project-root")
        .arg(generic_repo.path())
        .args(["verify", "--all", "--json"])
        .output()
        .unwrap();
    assert!(
        verify_json.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&verify_json.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&verify_json.stdout).unwrap();
    assert_eq!(summary["passed"], true);
    assert_eq!(summary["quality"]["enabled"], false);
    assert_eq!(summary["quality"]["status"], "not_configured");
    assert_eq!(summary["quality"]["full_quality_status"], "not_configured");
    let machine: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            generic_repo
                .path()
                .join(".harness-gate/reports/test_result.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(machine.get("quality").is_none());

    // 4. Existing quality.toml MUST block init --execution-only EVEN WITH --force,
    //    preserving original flow.toml and quality.toml bytes!
    let quality_project = tempfile::tempdir().unwrap();
    assert!(Command::new(binary)
        .arg("--project-root")
        .arg(quality_project.path())
        .args(["init", "--preset", "rust-api", "--presets-dir"])
        .arg(&catalog)
        .output()
        .unwrap()
        .status
        .success());
    let orig_quality =
        std::fs::read(quality_project.path().join(".harness-gate/quality.toml")).unwrap();
    let orig_flow = std::fs::read(quality_project.path().join(".harness-gate/flow.toml")).unwrap();
    let blocked = Command::new(binary)
        .arg("--project-root")
        .arg(quality_project.path())
        .args([
            "init",
            "--preset",
            "rust-api",
            "--execution-only",
            "--force",
            "--presets-dir",
        ])
        .arg(&catalog)
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("quality.toml"));
    assert_eq!(
        std::fs::read(quality_project.path().join(".harness-gate/quality.toml")).unwrap(),
        orig_quality
    );
    assert_eq!(
        std::fs::read(quality_project.path().join(".harness-gate/flow.toml")).unwrap(),
        orig_flow
    );

    // 5. Dangling symlink at quality.toml MUST also block init --execution-only --force!
    let dangling_proj = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dangling_proj.path().join(".harness-gate")).unwrap();
    std::os::unix::fs::symlink(
        dangling_proj.path().join("nonexistent-target"),
        dangling_proj.path().join(".harness-gate/quality.toml"),
    )
    .unwrap();
    let blocked_link = Command::new(binary)
        .arg("--project-root")
        .arg(dangling_proj.path())
        .args(["init", "--preset", "generic", "--execution-only", "--force"])
        .output()
        .unwrap();
    assert!(!blocked_link.status.success());
    assert!(!dangling_proj
        .path()
        .join(".harness-gate/flow.toml")
        .exists());

    // 6. Non-Git directory initialized with generic fails on Git-dependent verify step.
    let nogit = tempfile::tempdir().unwrap();
    assert!(Command::new(binary)
        .arg("--project-root")
        .arg(nogit.path())
        .args(["init", "--preset", "generic", "--execution-only"])
        .output()
        .unwrap()
        .status
        .success());
    let nogit_verify = Command::new(binary)
        .arg("--project-root")
        .arg(nogit.path())
        .args(["verify", "--all"])
        .output()
        .unwrap();
    assert!(!nogit_verify.status.success());

    // 7. B4: Plain `init --preset generic --force` on a quality-configured project preserves
    //    quality.toml and must NOT misreport it as flow-only / no quality result.
    let plain_generic = Command::new(binary)
        .arg("--project-root")
        .arg(quality_project.path())
        .args(["init", "--preset", "generic", "--force"])
        .output()
        .unwrap();
    assert!(
        plain_generic.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&plain_generic.stderr)
    );
    let plain_stdout = String::from_utf8(plain_generic.stdout).unwrap();
    assert!(plain_stdout.contains("Existing .harness-gate/quality.toml was preserved"));
    assert!(!plain_stdout.contains("Flow-only mode"));
    assert!(!plain_stdout.contains("no quality result"));
    assert_eq!(
        std::fs::read(quality_project.path().join(".harness-gate/quality.toml")).unwrap(),
        orig_quality
    );

    // 8. C1: End-to-end runnable external preset WITH recipe + pack under --execution-only:
    //    config check -> verify --plan --all --json -> actual verify --all --json (#204 summary + 2 builtin gates).
    let runnable_catalog = tempfile::tempdir().unwrap();
    let runnable_flow = r#"
version = 2
[project]
name = "app-exec"
default_profile = "full"
hook_profile = "hook"
[paths]
reports = ".harness-gate/reports"
audit_config = ".harness-gate/audit.toml"
secrets_config = ".harness-gate/secrets.toml"
[scope]
unmatched = "all"
rules = [{ patterns = ["**"], components = ["app"] }]
[[steps]]
id = "app.check"
label = "app check"
component = "app"
profiles = ["full", "hook", "ci"]
program = "git"
args = ["diff", "--check"]
cwd = "{root}"
log = "app_check.log"
timeout_secs = 30
"#;
    std::fs::create_dir_all(runnable_catalog.path().join("packs")).unwrap();
    std::fs::write(runnable_catalog.path().join("app.flow.toml"), runnable_flow).unwrap();
    std::fs::copy(
        catalog.join("rust-api.packs.json"),
        runnable_catalog.path().join("app.packs.json"),
    )
    .unwrap();
    std::fs::copy(
        catalog.join("packs/rust.json"),
        runnable_catalog.path().join("packs/rust.json"),
    )
    .unwrap();
    std::fs::write(
        runnable_catalog.path().join("catalog.json"),
        r#"{"schema":"harness-preset-catalog/v1","presets":{"runnable-recipe":{"description":"Runnable with recipe","flow":"app.flow.toml","recipe":"app.packs.json"}},"packs":{"rust":"packs/rust.json"}}"#,
    )
    .unwrap();
    let e2e_repo = tempfile::tempdir().unwrap();
    let init_e2e = Command::new(binary)
        .arg("--project-root")
        .arg(e2e_repo.path())
        .args([
            "init",
            "--preset",
            "runnable-recipe",
            "--execution-only",
            "--presets-dir",
        ])
        .arg(runnable_catalog.path())
        .output()
        .unwrap();
    assert!(
        init_e2e.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&init_e2e.stderr)
    );
    assert!(!e2e_repo.path().join(".harness-gate/quality.toml").exists());
    for git_args in [
        &["init", "--quiet"][..],
        &["config", "user.name", "E2E Test"],
        &["config", "user.email", "e2e@example.invalid"],
        &["config", "commit.gpgsign", "false"],
        &["add", "."],
        &["commit", "--quiet", "-m", "e2e"],
    ] {
        assert!(Command::new("git")
            .args(git_args)
            .current_dir(e2e_repo.path())
            .output()
            .unwrap()
            .status
            .success());
    }
    assert!(Command::new(binary)
        .arg("--project-root")
        .arg(e2e_repo.path())
        .args(["config", "check"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(binary)
        .arg("--project-root")
        .arg(e2e_repo.path())
        .args(["verify", "--plan", "--all", "--json"])
        .output()
        .unwrap()
        .status
        .success());
    let e2e_verify = Command::new(binary)
        .arg("--project-root")
        .arg(e2e_repo.path())
        .args(["verify", "--all", "--json"])
        .output()
        .unwrap();
    assert!(
        e2e_verify.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&e2e_verify.stderr)
    );
    let e2e_summary: serde_json::Value = serde_json::from_slice(&e2e_verify.stdout).unwrap();
    assert_eq!(e2e_summary["schema"], "verification-result-summary/v1");
    assert_eq!(e2e_summary["passed"], true);
    assert_eq!(e2e_summary["quality"]["enabled"], false);
    assert_eq!(e2e_summary["quality"]["status"], "not_configured");
    assert_eq!(
        e2e_summary["quality"]["full_quality_status"],
        "not_configured"
    );
    let e2e_machine: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            e2e_repo
                .path()
                .join(".harness-gate/reports/test_result.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(e2e_machine.get("quality").is_none());
    let step_ids: Vec<&str> = e2e_machine["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        step_ids,
        vec![
            "builtin.secret-scan",
            "builtin.architecture-audit",
            "app.check"
        ]
    );
}
