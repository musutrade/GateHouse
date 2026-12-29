# Windows `step-cache/v1` Trusted Storage Backend Evaluation

Status: **Evaluated — FAIL-CLOSED BYPASS RETAINED** (Issue #216 / #207 Track B).

> **Engineering Policy statement (§8):** Normative [Engineering Policy](engineering-policy.md) semantics are **unchanged**. Windows hosts **must** keep the current fail-closed `BYPASS / CACHE_PLATFORM_UNSUPPORTED` execution behavior (and `cache-clear` explicit error) until every security guarantee and Windows CI acceptance gate defined below is implemented, audited, and verified on real Windows CI runners. Do **not** prematurely enable Windows cache storage using incomplete Unix-equivalent heuristics.

---

## 1. Current Implementation & Platform Guard Audit

Audited sources:
- [`tools/harness-gate/src/verify/cache/mod.rs`](../tools/harness-gate/src/verify/cache/mod.rs)
- [`tools/harness-gate/src/verify/cache/store.rs`](../tools/harness-gate/src/verify/cache/store.rs) (`#[cfg(unix)]`)
- [`tools/harness-gate/src/verify/cache/identity.rs`](../tools/harness-gate/src/verify/cache/identity.rs) (`#[cfg(unix)]`)
- [`tools/harness-gate/src/process/replay.rs`](../tools/harness-gate/src/process/replay.rs) (nonce `Ledger` with Unix and Windows backends)
- [`tools/harness-gate/src/utils/fs.rs`](../tools/harness-gate/src/utils/fs.rs) (`create_atomic_output` / `publish_atomic_output`)
- [`tools/harness-gate/Cargo.toml`](../tools/harness-gate/Cargo.toml) (`windows-sys` currently enables only `Win32_Foundation` and `Win32_System_Threading`)

Current runtime behavior on non-Unix (Windows) hosts:
1. `verify::cache::run()` validates the step parser first, checks `step.cache.is_none()`, and then calls `platform_bypass_reason(cfg!(unix), project.step_cache_dir.is_some())`.
2. On Windows (`!cfg!(unix)`), `platform_bypass_reason` unconditionally returns `Some("CACHE_PLATFORM_UNSUPPORTED")` regardless of whether `--step-cache-dir` was passed.
3. Core never creates, opens, or mutates any cache directory on Windows; it executes the command normally and records `schema_version = "step-cache/v1"`, `status = "BYPASS"`, `reason = "CACHE_PLATFORM_UNSUPPORTED"`, `key = null`, `source_invocation = null`.
4. `harness-gate cache-clear` returns an explicit error: `"step-cache/v1 storage is supported on Unix hosts only"`.
5. Cache-configured steps still enforce the cleared declared environment semantics and `config check` validation identically across Unix and Windows.

---

## 2. Security Parity Gap Analysis (Unix Today vs. Windows Requirements)

The Unix `step-cache/v1` backend relies on six tightly coupled filesystem, OS-identity, and concurrency guarantees. Existing Windows helpers in Core (`replay.rs` and `utils/fs.rs`) do **not** yet satisfy all six guarantees:

| Security Domain | Current Unix Guarantee (`store.rs` / `identity.rs` / `replay.rs`) | Current Windows Gap in Core | Required Windows Design Before Activation |
| --- | --- | --- | --- |
| **1. Directory ownership & ACL privacy** | `Ledger::open` walks from `/` checking every ancestor is owned by `geteuid()` or `root` with `mode & 0o022 == 0` (except sticky root dirs); `Store::open` enforces leaf `mode & 0o077 == 0` (`0700`) and rejects non-empty uninitialized directories. | `replay.rs::check_writable` skips ownership/ACL checks on Windows (`#[cfg(unix)]` only). `fs::create_dir` inherits parent DACLs (which under `%TEMP%`, shared drives, or CI workspaces may grant read/write to `Users`, `Everyone`, or other local accounts). | Create leaf directories with an explicit `SECURITY_ATTRIBUTES` protected DACL (`SE_DACL_PROTECTED`) granting access only to the current process token user SID (`GetTokenInformation(TokenUser)`), plus optional explicitly audited `SYSTEM` / `Administrators` policy; reject `NULL` DACLs and any ACE granting read/write/modify/take-ownership to `Everyone`, `Users`, `Authenticated Users`, or foreign SIDs. Inspect `GetSecurityInfo` on the **held handle**, not a path. Verify ancestors up to volume root are real non-reparse directories without untrusted write ACEs. |
| **2. Symlink, junction, hardlink & reparse-point resistance** | `openat(dir_fd, name, flags \| O_NOFOLLOW \| O_CLOEXEC \| O_NONBLOCK, 0o600)` + post-open `fstat` verifies `is_file()`, `uid == geteuid()`, `mode & 0o077 == 0`, `nlink == 1`. `identity::checked_file` rejects symlinks in every component. | Windows has multiple reparse-point classes beyond POSIX symlinks: file/directory symlinks (`IO_REPARSE_TAG_SYMLINK`), NTFS directory junctions (`IO_REPARSE_TAG_MOUNT_POINT`), AppExecLinks, cloud placeholders, and volume mount points. `Path::is_symlink` does not catch every reparse point; `std::fs::OpenOptions` without `FILE_FLAG_OPEN_REPARSE_POINT` follows junctions; Alternate Data Streams (`file:stream`) and reserved DOS device names (`NUL`, `CON`, `COM1`, etc.) can alias paths. | Pin every ancestor directory with `FILE_FLAG_BACKUP_SEMANTICS \| FILE_FLAG_OPEN_REPARSE_POINT` and deny `FILE_SHARE_DELETE`; open every cache entry, key, lock, input, output, and toolchain file with `FILE_FLAG_OPEN_REPARSE_POINT`; verify via `GetFileInformationByHandle` and `GetFileType` that `dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0`, `FILE_TYPE_DISK`, not a directory, and (for cache files) `nNumberOfLinks == 1` and private owner SID/DACL. Reject `:` (ADS), reserved device names, and trailing dots/spaces in relative segments. Verify `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` identity matching Unix `(dev, ino)`. |
| **3. Exclusive nonblocking concurrency lock** | `flock(lock_fd, LOCK_EX \| LOCK_NB)` on `step-cache-v1.lock`; contention cleanly bypasses to normal execution. | No `flock` on Windows. Using `share_mode(0)` on data files interacts badly with Windows Defender / Search Indexer readers; byte-range locking requires explicit Win32 APIs. | Use `LockFileEx(LOCKFILE_EXCLUSIVE_LOCK \| LOCKFILE_FAIL_IMMEDIATELY)` on dedicated `step-cache-v1.lock` opened with private DACL and `FILE_FLAG_OPEN_REPARSE_POINT`. Verify contention returns a clean error mapped to `BYPASS` / normal execution and crashes release locks immediately when the OS closes the handle. |
| **4. Atomic publication, CSPRNG & crash durability** | Reads 32-byte Ed25519 seed from `/dev/urandom`; writes `gh-step-v1-pending` with `O_CREAT \| O_EXCL`, `sync_all`, atomic `renameat` in same dir, `dir.sync_all()`. Never overwrites/deletes unauthenticated files. | **Critical gap in `utils/fs.rs`:** `publish_atomic_output` on Windows performs `fs::remove_file(target)` followed by `fs::rename(temporary, target)` — a non-atomic delete-then-rename window vulnerable to crash loss or target swap. `/dev/urandom` does not exist on Windows. | Never use remove-then-rename for cache entries. Use `BCryptGenRandom(BCRYPT_USE_SYSTEM_PREFERRED_RNG)` for the Ed25519 host key (created with private DACL and `create_new(true)`). Flush staging file with `FILE_FLAG_WRITE_THROUGH` + `FlushFileBuffers`, then publish via handle-based `SetFileInformationByHandle(FileRenameInfoEx)` with `FILE_RENAME_FLAG_REPLACE_IF_EXISTS \| FILE_RENAME_FLAG_POSIX_SEMANTICS` (supported on Windows 10 1809+ / Windows Server 2019+), failing closed if the filesystem does not support atomic POSIX rename semantics. Verify Ed25519 signature immediately before any unlink (`FileDispositionInfoEx`) during eviction or `cache-clear`. |
| **5. Cache identity, case-insensitivity & path containment** | Binds `os`, `arch`, `core_digest`, exact bytes + Unix `permissions().mode()`, `source`, `dependencies`, `tools`, `effective_cwd`, `effective_args`, `head`, `environment`, `policies`. Rejects `directory.starts_with(&project.root) \|\| project.root.starts_with(&directory)`. | Three Windows-specific pitfalls: (a) `identity::hash_file` skips `permissions().mode()` on non-Unix, omitting `readonly` / attribute changes; (b) Windows environment variable names are case-insensitive (`PATH` vs `Path`), whereas `identity::environment_inputs` compares `remove_env` case-sensitively; (c) `directory.starts_with(&project.root)` can miss overlap if one side carries a `\\?\` verbatim prefix or different casing (`C:\Repo` vs `\\?\c:\repo`). | Canonicalize **both** `step_cache_dir` and `project.root` and compare normalized volume/file-index ancestor chains (as in `replay.rs` Windows tests) to guarantee overlap rejection across verbatim/ordinary/mixed-case spellings. Canonicalize Windows env var names case-insensitively when matching `cache.environment` and `remove_env` while binding exact observed values. Bind an explicit Windows file-metadata subset (e.g., `readonly` attribute + file size + bytes) under `os = "windows"`. Verify `core_digest()` opens the running `.exe` with `FILE_SHARE_READ \| FILE_SHARE_DELETE`. |
| **6. Output revalidation & log restore** | On HIT: verifies Ed25519 signature, key, step/provenance, 7-day age, log digest, every declared output hash, and full second input identity hash; restores log atomically and re-runs current parser. | Log restoration uses `utils::fs::create_atomic_output(&log, true)` (non-atomic delete+rename on Windows) and output revalidation needs reparse-point/junction checks. | Enforce reparse-point/ADS rejection on all declared output files during `identity::outputs`; upgrade log restoration on Windows to reject reparse-point targets and publish without a delete-then-rename race; preserve mandatory parser re-evaluation and built-in secrets/audit execution on every HIT. |

---

## 3. Explicit Non-Claims & Trust Boundaries

Consistent with [Step Cache](step-cache.md) and [Engineering Policy](engineering-policy.md):
- `step-cache/v1` is **not** an OS sandbox and does **not** enforce process containment against a hostile same-user process holding the same Windows user SID/token.
- Enabling Windows storage requires **no** relaxation of CRAP (`<= 30`), line/region coverage (`>= 80%`), fail-closed evidence verification, or mandatory built-in gate execution.
- Adding Win32 security crates/features (`windows-sys` features `Win32_Security`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem`, `Win32_Security_Cryptography`) requires explicit `Cargo.lock` and cross-platform build review.

---

## 4. Acceptance Gate Criteria & Windows CI Test Plan

A future PR proposing to activate Windows `step-cache/v1` storage MUST pass **all** of the following acceptance gates on native `windows-2025` CI runners (in addition to existing Linux/macOS suites):

1. **Positive Lifecycle & Isolation**:
   - `verify --plan --json` emits `CACHE_RUNTIME_NOT_VALIDATED` and does **not** create or touch `--step-cache-dir`.
   - First `verify --all --step-cache-dir <PRIVATE_DIR>` records `MISS / CACHE_ENTRY_ABSENT`, executes command, stores signed entry, and passes mandatory built-in gates.
   - Second `verify --all` records `HIT / CACHE_INPUTS_AND_OUTPUTS_VERIFIED` with a fresh `invocation_id`, restores and re-parses the authenticated log, and runs mandatory built-in gates without re-executing the cached step.
   - Modifying any tracked source, ignored declared input, declared output, toolchain binary/file, `flow.toml` config, profile, or declared environment variable (including mixed-case Windows env names) forces `MISS`.
   - Omitting `--step-cache-dir` records `BYPASS / CACHE_HOST_DISABLED`.
   - `cache-clear --json` removes only verified owned entries and retains the private key, lock file, and any unknown/tampered/linked files.

2. **NTFS Ownership & DACL Negative Tests**:
   - Cache directory with an ACE granting write or read access to `Users`, `Authenticated Users`, or `Everyone` -> `BYPASS / CACHE_HOST_UNTRUSTED` (zero entries written).
   - Cache directory with inherited permissive parent DACL or missing `SE_DACL_PROTECTED` -> `BYPASS / CACHE_HOST_UNTRUSTED`.
   - Pre-populated directory containing an unrelated file -> `Store::open` rejects adoption (`CACHE_HOST_UNTRUSTED`).
   - Copied entry signed by a different host namespace key -> `MISS / CACHE_ENTRY_UNTRUSTED` (re-executes cleanly).

3. **Reparse-Point, Junction, Hardlink & Path-Aliasing Negative Tests**:
   - NTFS directory junction (`mklink /J`) as cache directory or as any parent component -> `BYPASS / CACHE_HOST_UNTRUSTED` without following or deleting target files.
   - File symlink or directory junction in declared `inputs`, `outputs`, or `toolchain` -> `BYPASS / CACHE_INPUT_UNBOUND` / `MISS / CACHE_OUTPUT_MISSING_OR_CHANGED`.
   - Hardlinked (`mklink /H`) cache entry pointing to an external file -> rejected on `load` (`CACHE_ENTRY_UNTRUSTED`) and retained untouched by `cache-clear` (external file preserved).
   - Alternate Data Stream (`file.txt:stream`) or reserved device name (`NUL`, `CON`) -> rejected fail-closed.
   - Verbatim/ordinary/case-variant overlap (`C:\repo\cache`, `\\?\c:\REPO\cache`, parent of `project.root`) -> `BYPASS / CACHE_HOST_UNTRUSTED`.

4. **Concurrency, Atomic Publication & Failure Durability Tests**:
   - Two concurrent processes holding `step-cache-v1.lock`: contending process falls back cleanly to normal execution without corrupting or deleting cached records.
   - Interrupted/tampered `gh-step-v1-pending` file blocks subsequent writes (`CACHE_STORE_REJECTED`) and is retained by `cache-clear` (`retained >= 1`).
   - Replacement publication uses atomic `FileRenameInfoEx` (POSIX replace semantics) with zero delete-then-rename window; verifying non-NTFS / unsupported filesystems fail closed cleanly to `CACHE_STORE_REJECTED`.

5. **Current Regression Coverage (Enforced Today)**:
   - Platform decision contract (`verify::cache::platform_bypass_reason`) verified on all platforms (`src/verify/cache/mod.rs`).
   - Windows CLI fail-closed test (`tools/harness-gate/tests/step_cache_windows_test.rs`) verifies `verify --all` reports `BYPASS / CACHE_PLATFORM_UNSUPPORTED` without creating the cache directory and `cache-clear` fails explicitly on Windows CI.
   - Unix security invariant tests (`src/verify/cache/tests.rs` & `store.rs`) continuously guard symlink, hardlink, ownership/mode, containment, and cross-key boundaries.

---

## 5. Related Documentation

- [Local Deterministic Step Cache (`step-cache/v1`)](step-cache.md)
- [Engineering Policy](engineering-policy.md)
- [Runtime Protocol Generation Evolution & Retirement Matrix](runtime-protocol-retirement-matrix.md)
- [Core API Contracts](core-api-contracts.md)
