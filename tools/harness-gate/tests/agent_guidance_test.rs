#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn open_pty() -> (fs::File, fs::File) {
    let (mut master, mut slave) = (-1, -1);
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
    let (master, slave) = unsafe { (fs::File::from_raw_fd(master), fs::File::from_raw_fd(slave)) };
    assert_ne!(
        unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
        -1
    );
    (master, slave)
}

fn run_interactive(root: &Path, target: &str, answer: &[u8]) -> (bool, String, String) {
    let (mut master, slave) = open_pty();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_harness-gate"));
    cmd.arg("--project-root")
        .arg(root)
        .args(["agent-guidance", "--target", target]);
    let mut child = ChildGuard(
        cmd.stdin(slave.try_clone().unwrap())
            .stderr(slave)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut tty_output = Vec::new();
    let mut sent = false;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for prompt: {}",
            String::from_utf8_lossy(&tty_output)
        );
        let mut buf = [0u8; 4096];
        match master.read(&mut buf) {
            Ok(n) => tty_output.extend_from_slice(&buf[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.raw_os_error() == Some(libc::EIO) => {}
            Err(e) => panic!("{e}"),
        }
        if !sent && String::from_utf8_lossy(&tty_output).contains("Apply managed guidance update") {
            master.write_all(answer).unwrap();
            sent = true;
        }
        if let Some(status) = child.0.try_wait().unwrap() {
            let mut stdout = String::new();
            child
                .0
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut stdout)
                .unwrap();
            return (
                status.success(),
                stdout,
                String::from_utf8_lossy(&tty_output).into_owned(),
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn fixture_project() -> TempDir {
    let dir = TempDir::new().unwrap();
    let init = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(dir.path())
        .args(["init", "--preset", "generic"])
        .output()
        .unwrap();
    assert!(init.status.success());
    dir
}

#[test]
fn noninteractive_refuses_to_write_and_dry_run_previews_without_writing() {
    let dir = fixture_project();
    let denied = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(dir.path())
        .args(["agent-guidance", "--target", "AGENTS.md"])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(!dir.path().join("AGENTS.md").exists());

    let invalid_target = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(dir.path())
        .args(["agent-guidance", "--target", "README.md", "--dry-run"])
        .output()
        .unwrap();
    assert!(!invalid_target.status.success());

    let preview = Command::new(env!("CARGO_BIN_EXE_harness-gate"))
        .arg("--project-root")
        .arg(dir.path())
        .args(["agent-guidance", "--target", "CLAUDE.md", "--dry-run"])
        .output()
        .unwrap();
    assert!(preview.status.success());
    let stdout = String::from_utf8(preview.stdout).unwrap();
    assert!(stdout.contains("+++ b/CLAUDE.md"));
    assert!(stdout.contains("Never lower thresholds"));
    assert!(stdout.contains("Never delete, skip, or silence failing tests."));
    assert!(stdout.contains("Never self-approve waivers."));
    assert!(stdout.contains("Never reset baselines"));
    assert!(stdout.contains("ci-plugin-test-handoff.json"));
    assert!(stdout.contains("substitute for full CI verification"));
    // Generic preset has no `ci` profile -> must NOT fabricate `--profile ci`!
    assert!(!stdout.contains("--profile ci"));
    assert!(!dir.path().join("CLAUDE.md").exists());
}

#[test]
fn interactive_confirmation_cancel_idempotency_custom_sections_crlf_and_permissions() {
    let dir = fixture_project();
    // Cancel / empty / EOF -> zero writes
    for cancel in [b"n\n".as_slice(), b"\n", b"\x04"] {
        let (ok, _, _) = run_interactive(dir.path(), "AGENTS.md", cancel);
        assert!(!ok);
        assert!(!dir.path().join("AGENTS.md").exists());
    }

    // Create AGENTS.md with custom CRLF sections and 0o640 permissions
    let agents = dir.path().join("AGENTS.md");
    let custom_header = "# Custom Repo Rules\r\nKeep this header intact.\r\n";
    fs::write(&agents, custom_header).unwrap();
    fs::set_permissions(&agents, fs::Permissions::from_mode(0o640)).unwrap();

    let (ok, _, stderr) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(ok, "stderr={stderr}");
    assert!(stderr.contains("--- a/AGENTS.md"));
    assert!(stderr.contains("+++ b/AGENTS.md"));

    let written = fs::read_to_string(&agents).unwrap();
    assert!(written.starts_with(custom_header));
    assert!(written.contains("\r\n<!-- harness-gate:agent-guidance:begin v1 sha256:"));
    assert!(written.contains("<!-- harness-gate:agent-guidance:end -->\r\n"));
    assert_eq!(
        fs::metadata(&agents).unwrap().permissions().mode() & 0o777,
        0o640
    );

    // Second run: identical content -> zero writes (mtime unchanged!)
    let mtime_before = fs::metadata(&agents).unwrap().modified().unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let (ok2, stdout2, _) = run_interactive(dir.path(), "AGENTS.md", b"n\n");
    assert!(ok2);
    assert!(stdout2.contains("already up to date"));
    assert_eq!(
        fs::metadata(&agents).unwrap().modified().unwrap(),
        mtime_before
    );

    // Also test CLAUDE.md creation from scratch
    let (ok3, _, _) = run_interactive(dir.path(), "CLAUDE.md", b"yes\n");
    assert!(ok3);
    assert!(dir.path().join("CLAUDE.md").is_file());
}

#[test]
fn rejects_hand_edits_marker_anomalies_symlinks_locks_and_concurrent_modifications() {
    let dir = fixture_project();
    let agents = dir.path().join("AGENTS.md");
    let (ok, _, _) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(ok);
    let valid = fs::read_to_string(&agents).unwrap();

    // 1. Hand-edit inside managed block -> rejected, original preserved
    let hand_edited = valid.replace("Never self-approve waivers.", "Hand edited line.");
    fs::write(&agents, &hand_edited).unwrap();
    let (ok, _, stderr) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(!ok);
    assert!(stderr.contains("manually edited"));
    assert_eq!(fs::read_to_string(&agents).unwrap(), hand_edited);

    // 2. Malformed / duplicate markers -> rejected, original preserved
    let duplicated = format!("{valid}\n{valid}");
    fs::write(&agents, &duplicated).unwrap();
    let (ok, _, _) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(!ok);
    assert_eq!(fs::read_to_string(&agents).unwrap(), duplicated);

    // 3. Symlink target -> rejected
    let claude = dir.path().join("CLAUDE.md");
    std::os::unix::fs::symlink(&agents, &claude).unwrap();
    let (ok, _, stderr) = run_interactive(dir.path(), "CLAUDE.md", b"y\n");
    assert!(!ok);
    assert!(stderr.contains("symbolic link"));

    // 4. Cooperative lock held -> rejected
    fs::remove_file(&claude).unwrap();
    let lock = dir.path().join(".CLAUDE.md.guidance.lock");
    fs::write(&lock, "other-process").unwrap();
    let (ok, _, stderr) = run_interactive(dir.path(), "CLAUDE.md", b"y\n");
    assert!(!ok);
    assert!(stderr.contains("lock"));
    assert!(!claude.exists());
    fs::remove_file(&lock).unwrap();

    // 5. Concurrent creation after preview -> rejected without clobbering!
    let (mut master, slave) = open_pty();
    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(dir.path())
            .args(["agent-guidance", "--target", "CLAUDE.md"])
            .stdin(slave.try_clone().unwrap())
            .stderr(slave)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut buf_all = Vec::new();
    let mut raced = false;
    loop {
        assert!(Instant::now() < deadline);
        let mut buf = [0u8; 4096];
        if let Ok(n) = master.read(&mut buf) {
            buf_all.extend_from_slice(&buf[..n]);
        }
        if !raced && String::from_utf8_lossy(&buf_all).contains("Apply managed guidance update") {
            fs::write(&claude, "concurrently created file").unwrap();
            master.write_all(b"y\n").unwrap();
            raced = true;
        }
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        fs::read_to_string(&claude).unwrap(),
        "concurrently created file"
    );
}

#[test]
fn defers_lock_until_confirmation_and_idempotent_rerun_works_in_readonly_root_a2() {
    let dir = fixture_project();
    let lock_path = dir.path().join(".AGENTS.md.guidance.lock");

    // 1. While waiting for interactive confirmation, NO lockfile exists on disk; cancelling writes nothing.
    let (mut master, slave) = open_pty();
    let mut child = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_harness-gate"))
            .arg("--project-root")
            .arg(dir.path())
            .args(["agent-guidance", "--target", "AGENTS.md"])
            .stdin(slave.try_clone().unwrap())
            .stderr(slave)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut buf_all = Vec::new();
    let mut answered = false;
    loop {
        assert!(Instant::now() < deadline);
        let mut buf = [0u8; 4096];
        if let Ok(n) = master.read(&mut buf) {
            buf_all.extend_from_slice(&buf[..n]);
        }
        if !answered && String::from_utf8_lossy(&buf_all).contains("Apply managed guidance update")
        {
            assert!(
                !lock_path.exists(),
                "cooperative lock must NOT be created before confirmation"
            );
            master.write_all(b"n\n").unwrap();
            answered = true;
        }
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(!status.success());
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!lock_path.exists());
    assert!(!dir.path().join("AGENTS.md").exists());

    // 2. Write AGENTS.md once, then chmod root to 0o555 (read-only directory!) and re-run:
    //    idempotent path must succeed with ZERO file/lock create or delete events!
    let (ok, _, _) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(ok);
    let agents = dir.path().join("AGENTS.md");
    let mtime_before = fs::metadata(&agents).unwrap().modified().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let (ok_ro, stdout_ro, stderr_ro) = run_interactive(dir.path(), "AGENTS.md", b"n\n");
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        ok_ro,
        "idempotent rerun failed in read-only dir: {stderr_ro}"
    );
    assert!(stdout_ro.contains("already up to date"));
    assert_eq!(
        fs::metadata(&agents).unwrap().modified().unwrap(),
        mtime_before
    );
    assert!(!lock_path.exists());
}

#[test]
fn candidate_output_byte_limit_allows_exact_1mib_and_rejects_oversized_a3() {
    const LIMIT: usize = 1024 * 1024;
    let dir = fixture_project();
    // Discover exact generated block byte length from a fresh creation.
    let (ok, _, _) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(ok);
    let block_len = fs::read(dir.path().join("AGENTS.md")).unwrap().len();
    fs::remove_file(dir.path().join("AGENTS.md")).unwrap();

    // 1. Custom prefix + "\n\n" + block == exactly 1 MiB -> succeeds and re-reads cleanly!
    let exact_prefix = format!("{}\n\n", "a".repeat(LIMIT - block_len - 2));
    let agents = dir.path().join("AGENTS.md");
    fs::write(&agents, &exact_prefix).unwrap();
    let (ok_exact, _, stderr_exact) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(
        ok_exact,
        "exact 1 MiB candidate should succeed: {stderr_exact}"
    );
    assert_eq!(fs::read(&agents).unwrap().len(), LIMIT);
    let (ok_reread, stdout_reread, stderr_reread) =
        run_interactive(dir.path(), "AGENTS.md", b"n\n");
    assert!(
        ok_reread,
        "exact 1 MiB file must be re-readable: {stderr_reread}"
    );
    assert!(stdout_reread.contains("already up to date"));

    // 2. Custom prefix + "\n\n" + block == 1 MiB + 1 -> rejected before writing, original preserved!
    let over_prefix = format!("{}\n\n", "b".repeat(LIMIT - block_len - 1));
    fs::write(&agents, &over_prefix).unwrap();
    let (ok_over, _, stderr_over) = run_interactive(dir.path(), "AGENTS.md", b"y\n");
    assert!(!ok_over, "1 MiB + 1 candidate must be rejected");
    assert!(stderr_over.contains("1048576"), "stderr={stderr_over}");
    assert_eq!(fs::read_to_string(&agents).unwrap(), over_prefix);
}
