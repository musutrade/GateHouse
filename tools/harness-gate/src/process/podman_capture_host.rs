//! Read-only Podman host; no Docker wire, journal, lease or mutation authority.
use super::{fd_inputs::SealedInputs, raw_adapter, HostPolicy};
use anyhow::Context as _;
use gatehouse_runtime_protocol::lifecycle_v2::{
    capture_wire::{decode_response, CaptureRequest},
    installation::VerifiedPodmanInstallation,
    plan_record::{PlanInputs, PlanRecord},
};
use std::{
    fs::File,
    os::fd::{AsRawFd, FromRawFd},
    process::Command,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, &'static str>;
/// Project-selected, fixed read-only installation mapping. Never discovers a socket
/// or executable from the environment and never persists the returned evidence.
#[allow(dead_code)]
pub(crate) fn capture_installed(
    project: &crate::project::Project,
    image_id: String,
    inputs: PlanInputs,
    timeout_ms: u32,
    cancelled: impl Fn() -> bool,
) -> Result<PlanRecord> {
    capture_mapped(&project.root, image_id, inputs, timeout_ms, cancelled)
}
fn capture_mapped(
    root: &std::path::Path,
    image_id: String,
    inputs: PlanInputs,
    timeout_ms: u32,
    cancelled: impl Fn() -> bool,
) -> Result<PlanRecord> {
    if !root.is_absolute()
        || root
            .canonicalize()
            .map_err(|_| "Podman project root unavailable")?
            != root
    {
        return Err("Podman project root must be canonical and absolute");
    }
    let host = root.join(".harness-gate/runtime/podman-capture-v1/host.json");
    let installation = VerifiedPodmanInstallation::load(&host)?;
    capture(&installation, image_id, inputs, timeout_ms, cancelled)
}
#[allow(dead_code)]
pub(crate) fn capture(
    installation: &VerifiedPodmanInstallation,
    image_id: String,
    inputs: PlanInputs,
    timeout_ms: u32,
    cancelled: impl Fn() -> bool,
) -> Result<PlanRecord> {
    capture_observed(installation, image_id, inputs, timeout_ms, cancelled, || {})
}
fn capture_observed(
    installation: &VerifiedPodmanInstallation,
    image_id: String,
    inputs: PlanInputs,
    timeout_ms: u32,
    cancelled: impl Fn() -> bool,
    after_revalidation: impl FnOnce(),
) -> Result<PlanRecord> {
    let started = Instant::now();
    if !(1..=30000).contains(&timeout_ms) || cancelled() {
        return Err("Podman capture budget rejected");
    }
    let request = CaptureRequest {
        schema: "gate-runtime/podman-capture-v1".into(),
        profile: installation.identity()?.profile.clone(),
        invocation: nonce()?,
        image_id,
        inputs,
        timeout_ms,
    };
    let request_bytes = request.encode()?;
    let expected = installation.capture_expected(&request)?;
    let descriptors =
        SealedInputs::with_held_config(installation.config_file()?, &expected.encode(&request)?)
            .map_err(|_| "Podman capture descriptor setup")?;
    let (output, policy) = dispatch_capture(
        installation,
        descriptors,
        request_bytes,
        timeout_ms,
        started,
        &cancelled,
    )?;
    validate_capture_output(&output, &policy)?;
    let record = decode_response(
        &output.stdout.bytes,
        &request,
        &expected,
        installation.context()?,
    )?;
    installation.match_record(&record)?.revalidate()?;
    if cancelled() || started.elapsed() >= Duration::from_millis(timeout_ms as u64) {
        return Err("Podman capture final boundary expired or cancelled");
    }
    installation.match_record(&record)?.revalidate()?;
    after_revalidation();
    installation.match_record(&record)?.revalidate()?;
    if cancelled() || started.elapsed() >= Duration::from_millis(timeout_ms as u64) {
        return Err("Podman capture post-revalidation expired or cancelled");
    }
    Ok(record)
}
fn dispatch_capture(
    installation: &VerifiedPodmanInstallation,
    descriptors: SealedInputs,
    request_bytes: Vec<u8>,
    timeout_ms: u32,
    started: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<(raw_adapter::ProcessOutput, HostPolicy)> {
    let fd = unsafe {
        libc::fcntl(
            installation.executable_file()?.as_raw_fd(),
            libc::F_DUPFD_CLOEXEC,
            5,
        )
    };
    if fd < 0 {
        return Err("Podman executable descriptor duplicate");
    }
    let executable = unsafe { File::from_raw_fd(fd) };
    let mut command = Command::new(format!("/proc/self/fd/{}", executable.as_raw_fd()));
    command.env_clear().current_dir("/");
    let policy = HostPolicy {
        max_stdout_bytes: 24 * 1024 * 1024,
        max_stderr_bytes: 65536,
        max_output_bytes: 24 * 1024 * 1024 + 65536,
        reader_deadline: Duration::from_secs(2),
        ..HostPolicy::default()
    };
    installation.revalidate()?;
    let output = raw_adapter::run_with_exact_inputs(
        command,
        descriptors,
        &policy,
        timeout_ms as u64,
        request_bytes,
        started,
        cancelled,
    )
    .map_err(|_| "Podman capture transport failure")?;
    Ok((output, policy))
}

fn validate_capture_output(output: &raw_adapter::ProcessOutput, policy: &HostPolicy) -> Result<()> {
    raw_adapter::validate_process_output(output, policy)
        .map_err(|_| "Podman capture output rejected")?;
    if !output.status.success()
        || output.timed_out
        || output.was_cancelled
        || output.request_write_error.is_some()
        || !output.stderr.bytes.is_empty()
    {
        return Err("Podman capture unsuccessful; output discarded");
    }
    Ok(())
}

fn nonce() -> Result<String> {
    let mut bytes = [0u8; 16];
    let mut offset = 0;
    while offset < bytes.len() {
        let n = unsafe {
            libc::getrandom(bytes[offset..].as_mut_ptr().cast(), bytes.len() - offset, 0)
        };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if n <= 0 {
            return Err("Podman invocation entropy unavailable");
        }
        offset += n as usize;
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Writes encoded Podman capture evidence to borrowed stdout (fd 1) in
/// nonblocking mode using an absolute deadline established before capture.
pub(crate) fn write_podman_evidence(bytes: &[u8], deadline: Instant) -> anyhow::Result<()> {
    write_podman_evidence_to(1, bytes, deadline)
}

trait NonblockingSink {
    fn write_some(&mut self, buf: &[u8]) -> isize;
    fn poll_writable(&mut self, timeout_ms: i32) -> i32;
    fn last_error(&self) -> std::io::Error;
    fn is_cancelled(&mut self) -> bool;
    fn now(&self) -> Instant;
}

struct BorrowedFdSink {
    fd: i32,
}

impl NonblockingSink for BorrowedFdSink {
    fn write_some(&mut self, buf: &[u8]) -> isize {
        // SAFETY: Linux-only module (`cfg(target_os = "linux")` in `process/mod.rs`).
        // `buf.as_ptr()` is valid for `buf.len()` bytes for the duration of the syscall.
        // `self.fd` is a caller-borrowed file descriptor that remains open until after
        // `write_podman_evidence_to` returns; this function never closes or takes ownership of it.
        unsafe { libc::write(self.fd, buf.as_ptr().cast(), buf.len()) }
    }

    fn poll_writable(&mut self, timeout_ms: i32) -> i32 {
        let mut poll = libc::pollfd {
            fd: self.fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: Linux-only module. `&mut poll` points to a valid single `libc::pollfd`
        // element (`nfds == 1`) alive for the entire syscall duration.
        unsafe { libc::poll(&mut poll, 1, timeout_ms) }
    }

    fn last_error(&self) -> std::io::Error {
        std::io::Error::last_os_error()
    }

    fn is_cancelled(&mut self) -> bool {
        crate::process::cancelled()
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

struct RestoreFdFlags {
    fd: i32,
    original_flags: i32,
}

impl Drop for RestoreFdFlags {
    fn drop(&mut self) {
        // SAFETY: Linux-only module. Best-effort restoration of the pre-existing file
        // status flags on the borrowed descriptor `self.fd` without closing it. Errors
        // from `F_SETFL` during drop are intentionally ignored (cannot propagate from Drop).
        unsafe {
            libc::fcntl(self.fd, libc::F_SETFL, self.original_flags);
        }
    }
}

fn write_nonblocking_loop(
    sink: &mut dyn NonblockingSink,
    bytes: &[u8],
    deadline: Instant,
) -> anyhow::Result<()> {
    let mut offset = 0;
    loop {
        anyhow::ensure!(
            !sink.is_cancelled() && sink.now() < deadline,
            "Podman evidence output expired or cancelled"
        );
        if offset == bytes.len() {
            return Ok(());
        }
        let n = sink.write_some(&bytes[offset..]);
        if n > 0 {
            offset += n as usize;
            continue;
        }
        if n == 0 {
            anyhow::bail!("Podman evidence stdout made no progress");
        }
        let error = sink.last_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            return Err(error).context("write Podman evidence");
        }
        let remaining = deadline.saturating_duration_since(sink.now());
        let timeout = remaining.as_millis().min(20) as i32;
        let result = sink.poll_writable(timeout);
        if result < 0 && sink.last_error().kind() != std::io::ErrorKind::Interrupted {
            return Err(sink.last_error()).context("poll Podman stdout");
        }
    }
}

/// Writes `bytes` to a caller-borrowed file descriptor `fd` without taking ownership.
///
/// Sets `O_NONBLOCK` only after reading existing flags via `F_GETFL`, restores the
/// original flags on every exit path via `RestoreFdFlags` (best-effort on `Drop`),
/// and checks cancellation and `deadline` before each write and completion check.
pub(crate) fn write_podman_evidence_to(
    fd: i32,
    bytes: &[u8],
    deadline: Instant,
) -> anyhow::Result<()> {
    // SAFETY: Linux-only module. `F_GETFL` reads status flags of the borrowed descriptor
    // without taking ownership or mutating state; invalid descriptors return `-1`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    anyhow::ensure!(flags >= 0, "read Podman stdout flags");
    // SAFETY: Linux-only module. `fd` was validated by `F_GETFL` above and stays open
    // for the lifetime of this call; we only OR `O_NONBLOCK` onto its existing flags.
    anyhow::ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0,
        "set Podman stdout nonblocking"
    );
    let _restore = RestoreFdFlags {
        fd,
        original_flags: flags,
    };
    let mut sink = BorrowedFdSink { fd };
    write_nonblocking_loop(&mut sink, bytes, deadline)
}

#[cfg(test)]
mod podman_output_tests {
    use super::{
        write_nonblocking_loop, write_podman_evidence_to, NonblockingSink, RestoreFdFlags,
    };
    use std::{
        collections::VecDeque,
        fs::File,
        io::{self, Read},
        os::fd::{AsRawFd, FromRawFd},
        time::{Duration, Instant},
    };

    enum WriteAction {
        Bytes(usize),
        Zero,
        Error(io::ErrorKind),
    }

    enum PollAction {
        Ready,
        Error(io::ErrorKind),
    }

    struct FakeSink {
        writes: VecDeque<WriteAction>,
        polls: VecDeque<PollAction>,
        poll_timeouts: Vec<i32>,
        written: Vec<u8>,
        last_err: io::ErrorKind,
        cancel_after_checks: Option<usize>,
        cancel_checks: usize,
        now: Instant,
    }

    impl FakeSink {
        fn new(now: Instant) -> Self {
            Self {
                writes: VecDeque::new(),
                polls: VecDeque::new(),
                poll_timeouts: Vec::new(),
                written: Vec::new(),
                last_err: io::ErrorKind::Other,
                cancel_after_checks: None,
                cancel_checks: 0,
                now,
            }
        }
    }

    impl NonblockingSink for FakeSink {
        fn write_some(&mut self, buf: &[u8]) -> isize {
            match self.writes.pop_front().expect("unexpected write_some call") {
                WriteAction::Bytes(count) => {
                    let take = count.min(buf.len());
                    self.written.extend_from_slice(&buf[..take]);
                    take as isize
                }
                WriteAction::Zero => 0,
                WriteAction::Error(kind) => {
                    self.last_err = kind;
                    -1
                }
            }
        }

        fn poll_writable(&mut self, timeout_ms: i32) -> i32 {
            self.poll_timeouts.push(timeout_ms);
            match self
                .polls
                .pop_front()
                .expect("unexpected poll_writable call")
            {
                PollAction::Ready => 1,
                PollAction::Error(kind) => {
                    self.last_err = kind;
                    -1
                }
            }
        }

        fn last_error(&self) -> io::Error {
            io::Error::from(self.last_err)
        }

        fn is_cancelled(&mut self) -> bool {
            self.cancel_checks += 1;
            self.cancel_after_checks
                .is_some_and(|limit| self.cancel_checks >= limit)
        }

        fn now(&self) -> Instant {
            self.now
        }
    }

    #[test]
    fn pipe_output_success_deadline_and_failure_restore_flags() {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let mut reader = unsafe { File::from_raw_fd(fds[0]) };
        let writer = unsafe { File::from_raw_fd(fds[1]) };
        let fd = writer.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };

        // Normal full write restores original flags.
        write_podman_evidence_to(fd, b"evidence", Instant::now() + Duration::from_secs(1)).unwrap();
        let mut bytes = [0; 8];
        reader.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"evidence");
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);

        // Empty write succeeds before deadline and fails when deadline already expired.
        write_podman_evidence_to(fd, b"", Instant::now() + Duration::from_secs(1)).unwrap();
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);
        assert!(write_podman_evidence_to(fd, b"", Instant::now()).is_err());
        assert!(write_podman_evidence_to(fd, b"x", Instant::now()).is_err());
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);

        // Full pipe times out within budget and restores flags.
        let start = Instant::now();
        assert!(write_podman_evidence_to(
            fd,
            &vec![b'x'; 1024 * 1024],
            start + Duration::from_millis(30)
        )
        .is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);

        // Closed reader (EPIPE) fails with context and restores flags.
        drop(reader);
        let err = write_podman_evidence_to(fd, b"x", Instant::now() + Duration::from_secs(1))
            .unwrap_err();
        assert!(err.to_string().contains("write Podman evidence"), "{err:#}");
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) }, flags);

        // Invalid fd fails at F_GETFL before installing guard.
        let err = write_podman_evidence_to(-1, b"x", Instant::now() + Duration::from_secs(1))
            .unwrap_err();
        assert!(
            err.to_string().contains("read Podman stdout flags"),
            "{err:#}"
        );

        // Best-effort Drop restoration when descriptor is already invalid does not panic.
        let restore_invalid = RestoreFdFlags {
            fd: -1,
            original_flags: 0,
        };
        drop(restore_invalid);
    }

    #[test]
    fn nonblocking_loop_handles_short_writes_eintr_poll_cancel_and_no_progress() {
        let now = Instant::now();
        let deadline = now + Duration::from_millis(500);

        // Short writes + write EINTR + WouldBlock + poll EINTR + Ready -> full payload.
        let mut sink = FakeSink::new(now);
        sink.writes.push_back(WriteAction::Bytes(3));
        sink.writes
            .push_back(WriteAction::Error(io::ErrorKind::Interrupted));
        sink.writes
            .push_back(WriteAction::Error(io::ErrorKind::WouldBlock));
        sink.polls
            .push_back(PollAction::Error(io::ErrorKind::Interrupted));
        sink.writes
            .push_back(WriteAction::Error(io::ErrorKind::WouldBlock));
        sink.polls.push_back(PollAction::Ready);
        sink.writes.push_back(WriteAction::Bytes(5));
        write_nonblocking_loop(&mut sink, b"evidence", deadline).unwrap();
        assert_eq!(sink.written, b"evidence");
        assert_eq!(sink.poll_timeouts, vec![20, 20]);

        // Poll timeout respects min(remaining_ms, 20).
        let mut short_deadline_sink = FakeSink::new(now);
        short_deadline_sink
            .writes
            .push_back(WriteAction::Error(io::ErrorKind::WouldBlock));
        short_deadline_sink.polls.push_back(PollAction::Ready);
        short_deadline_sink.writes.push_back(WriteAction::Bytes(2));
        write_nonblocking_loop(
            &mut short_deadline_sink,
            b"ok",
            now + Duration::from_millis(7),
        )
        .unwrap();
        assert_eq!(short_deadline_sink.poll_timeouts, vec![7]);

        // Zero-byte write fails with no-progress error.
        let mut zero_sink = FakeSink::new(now);
        zero_sink.writes.push_back(WriteAction::Zero);
        let err = write_nonblocking_loop(&mut zero_sink, b"abc", deadline).unwrap_err();
        assert!(err.to_string().contains("made no progress"), "{err:#}");

        // Non-EINTR poll error propagates context.
        let mut poll_err_sink = FakeSink::new(now);
        poll_err_sink
            .writes
            .push_back(WriteAction::Error(io::ErrorKind::WouldBlock));
        poll_err_sink
            .polls
            .push_back(PollAction::Error(io::ErrorKind::InvalidInput));
        let err = write_nonblocking_loop(&mut poll_err_sink, b"abc", deadline).unwrap_err();
        assert!(err.to_string().contains("poll Podman stdout"), "{err:#}");

        // Non-WouldBlock write error propagates context.
        let mut broken_sink = FakeSink::new(now);
        broken_sink
            .writes
            .push_back(WriteAction::Error(io::ErrorKind::BrokenPipe));
        let err = write_nonblocking_loop(&mut broken_sink, b"abc", deadline).unwrap_err();
        assert!(err.to_string().contains("write Podman evidence"), "{err:#}");

        // Cancellation detected after partial write stops immediately.
        let mut cancel_sink = FakeSink::new(now);
        cancel_sink.cancel_after_checks = Some(2);
        cancel_sink.writes.push_back(WriteAction::Bytes(2));
        let err = write_nonblocking_loop(&mut cancel_sink, b"abcdef", deadline).unwrap_err();
        assert!(err.to_string().contains("expired or cancelled"), "{err:#}");
        assert_eq!(cancel_sink.written, b"ab");
    }
}

#[cfg(test)]
mod tests;
