# Postgres externalization candidate (GateHouse #24)

Dated 2026-10-14. GateHouse tracks delivery across both repositories. GateProbes
owns the MIT-licensed `postgres-service` plugin, Postgres URL parsing, test-database
isolation, external health checks, container recipes, ecosystem templates and
legacy migration. Core retains generic process execution, timeouts, requiredness,
service lifecycle, leases/cleanup, result validation and final blocking decisions.
Engineering Policy thresholds, baseline/debt/ratchet, measurement series,
required gates and release authority are unchanged.

## Contract and trust

`service_checks` maps a service ID to a nonempty list of required checks. Each
pins an absolute installed executable, SHA-256, plugin/version identity,
`gate-service-check/v1`, timeout and explicit `pass_env`. Core executes the
artifact in the project root with inherited environment cleared, supplies the
protocol/mode/value variables, and bounds time and output. The value stays out
of argv and published plugin stdout/stderr. Digest verification before and after
execution and an exact JSON result bind the selected program to its evidence.
Failure, missing executable, digest mismatch, incompatible/malformed/missing
result, crash and timeout fail closed before dependent steps. Doctor invokes
the same service path; migration makes its service check required. This digest
binding assumes the user installed a trusted artifact; it is not an OS sandbox
or a new signing ceremony.

Managed services retain explicit Docker/Podman health recipes and Core-owned
cleanup. External Postgres checks require `pg_isready` on the explicitly forwarded
PATH. URL isolation rejects production database identity and non-test names;
remote use requires explicit `HARNESS_GATE_ALLOW_REMOTE_TEST_DATABASE` opt-in.
The plugin cannot waive a required Core check.

## Consumer inventory

| Consumer | Candidate disposition |
| --- | --- |
| `src/recipes/postgres.rs` | Removed; implementation/license/tests now in GateProbes |
| `config/model.rs`, flow schema | Dedicated external policy enum removed; generic `ServiceCheck` added |
| `service/mod.rs`, doctor service checks | Same generic service-check preparation; no URL or database-name rules |
| `config/loader.rs` | Reject old `external_value_policy` with actionable migration help |
| `config/migration.rs` | Reject v1 recipe migration; GateProbes owns conversion |
| `config/import.rs` | Reject legacy policies with migration help; offline preservation of generic required checks and execution gates |
| Config/preset/doctor/service/CI adoption tests | Explicit required external check fixtures or expected legacy rejection |
| `fixtures/preset-compat`, v1 fixture, ADRs, dogfood/evidence | Frozen historical bytes retained; no product fallback |
| Executable docs consistency | Asserts legacy rejection/help/no publication and unchanged migration source |
| Current EN/ZH configuration and ownership docs | Describe installed binding and compatible-Core migration |
| OpenSpec 4.2 original completion | Retained with appended dated correction |

No Postgres URL/naming/health implementation remains in the Core generic model
or active runtime. The secrets auditor's separate `postgres-url` secret format
is a historical security-audit contract, not a service policy or health recipe;
this issue does not remove its detection assurance.

## Upgrade, exit and rollback

Install and verify the plugin, run `gateprobes-postgres migrate --input <PATH>
--output <NEW_PATH> --project <NAME>`, then review and run `harness-gate config
check` with a compatible Core. The command refuses overwrite, retains the old
input, preserves step/policy configuration and binds its own installed executable
and digest. Existing quality configuration remains separate. Old v1 and v2
policies, including `none`, are rejected; deleting a policy field alone is not
an assurance-preserving migration. Ecosystem preset upgrades must preserve all
existing execution and quality gates while binding the installed check.

Compatibility exits when all active configs use explicit required checks and
an independently verified compatible released Core/plugin pair. v0.4.9 is
immutable and incompatible; GateProbes keeps that pin until a real compatible
release is verified. Release and package acceptance must fail in the meantime.
Plugin upgrades require explicit rebind; Core bytes do not change. Rollback
restores retained configuration with its compatible immutable artifact pair.
Do not mix a migrated flow with an old Core or remove checks to obtain success.

## Evidence and remaining certification

Developer evidence is frozen outside the checkout and delivered to the task
coordinator. Installed candidate acceptance exercises doctor, service steps and
verify plus failures using a fixed plugin artifact; Core is not rebuilt by
acceptance. It uses a deterministic health fixture because this host has no
host-installed `pg_isready`. Additional local acceptance on 2026-10-14 passed
the same 43 doctor/service-step/verify case records with real `pg_isready` and
an isolated `postgres:16-alpine` container (image
`sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea`).
The client ran through `docker exec`, with no published ports; the temporary
container was removed afterward. This certifies that Linux candidate path,
not a host client installation or another platform.

The local release-profile plugin archive also passed extracted-artifact and
prepared-preset acceptance with a candidate Core, and generated a CycloneDX 1.5
SBOM containing 62 components. All seven original preset steps, execution
policy, collectors, policies, full/ci memberships and generated policy files
were checked; the historical catalog and pack bytes remain unchanged.
Malformed plugin results have a fixed diagnostic so parser errors cannot
publish private values. Compatible released Core, hosted required
quality/critical-path certification and independent signed package publication
remain separate gates.

The production inventory retains the original coverage thresholds and boundaries.
Deleted recipe measurement is supported as an absent source on head;
`process/capture.rs` is a new measured production input with no continuity claim.
The coordinator must collect exact base/head inputs under the existing measurement
series. Critical-path source bindings are refreshed using the same function,
probe text, applicability and assertions; that refresh is not execution evidence.

## Final public delivery supplement — 2026-10-15

The candidate-era pending-release statements above are retained as history.
Core `v0.5.0` and GateProbes `postgres-service-v0.1.1` have now been independently
signed, published and verified. The [final public receipt](../releases/postgres-service-0.1.1-acceptance.md)
records exact source/run/asset identities, signatures and provenance, fresh Core
binary/crates.io installation, 47 live Linux service/doctor/verify records and all
three installed presets with preserved execution/quality gates. GateHouse PR #38
closed #24. The original 0.1.0 failed publication and immutable tags remain intact.
This closes the compatible-public-pair condition; it does not certify another
platform or change requiredness, thresholds, baseline/debt/ratchet or authority.
The [umbrella reconciliation](https://github.com/musutrade/GateHouse/blob/54673d92273d6faf52c35f4a637aa58814709eaf/docs/quality/issue-34/README.md) records the wider follow-up.
