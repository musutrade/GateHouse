# Reports, History Archives, Interactive Init & Hooks Guide

This guide collects the detailed operational workflows for offline HTML reports,
local history archiving/querying, dashboards, interactive initialization, and
explicit repository hooks.

---

## Interactive initialization

Run `harness-gate --project-root /path/to/project init --interactive` in a
terminal to pick a numbered preset and project name, inspect any replacement
warning, and confirm with `y`. Empty selection, `q`, EOF, or declining changes
no files. Existing configuration is preserved unless `--force` is given and
confirmed. Piped stdin is rejected; use `init --preset NAME` for automation.

- Includes built-in `generic` and any explicitly selected external catalog
  (`--presets-dir`, `HARNESS_GATE_PRESETS_DIR`, or locked `--plugin NAME`).
- An explicitly selected v2 external catalog may suggest one preset from
  declared root-file markers (`d` accepts; see
  [quality-presets.md](../quality-presets.md#opt-in-project-marker-recommendations)).
- Use `--project-name NAME` to override the directory-derived identifier.
- After initialization, run `harness-gate config check`, `harness-gate doctor`,
  `harness-gate verify --plan --all`, and then `harness-gate verify --all`.

---

## Optional offline verification HTML

Copy [`tools/harness-gate/templates/verification.html`](../../tools/harness-gate/templates/verification.html)
into your project (for example `templates/verification.html`) and enable it in
`.harness-gate/flow.toml`:

```toml
[report_templates]
root = "templates"
template = "templates/verification.html"
```

- Both `root` and `template` must remain inside the project root.
- Verification writes a self-contained `test_result.html` alongside the JSON and
  Markdown reports and seals it in the publication manifest (no server or
  network access required; works with or without JavaScript).
- Displays execution statuses, authoritative aggregate blockers, typed quality
  metrics, `coverage.line` map, Top-10 complexity/CRAP/low-coverage hotspots,
  and `ratchet.debt` category distributions (`none`, `new`, `improved`,
  `regressed`, `unchanged`, `resolved`) without recomputing Core decisions.
- Built-in HTML reports keep local source paths/spans (`source_url` is always
  `null`; legacy `report_templates.source_repository` is retired and ignored
  with a deprecation note).

### Export a completed HTML report for Actions download

`harness-gate report export --input <v1-index> --output <new-dir> --commit <full-sha>`
(or the equivalent top-level `harness-gate report-export ...`)
validates the manifested report and exports only `test_result.html` (max 2 MiB)
plus `provenance.json` without re-rendering or leaking raw logs. Pair with
GateProbes' optional [`report-artifact`](https://github.com/musutrade/GateProbes/blob/fffe3589e8920d14aba4e47338d316ecdbb3ba14/plugins/github-actions/actions/report-artifact/action.yml)
Action (`upload: 'false'` by default) for artifact-only CI uploads.

---

## Automatically archive completed local reports

<a id="自动归档已完成的本地报告"></a>

Opt in via `.harness-gate/flow.toml` (disabled by default):

```toml
[report_history]
archive = ".harness-gate/history"
```

- Must be a normalized repository-relative path disjoint from `paths.reports`
  and `report_templates.root`.
- Each completed `PASS`/`FAIL` invocation is verified, copied into an immutable
  snapshot under `snapshots/`, and indexed in `index.json`
  (`harness-report-history/v2`), with a local `.gitignore` excluding archived
  files. Incomplete evidence is never archived.
- Bounds: up to 300 snapshots, 1 GiB total snapshots, 64 MiB combined machine
  reports, 256 MiB / 8,192 entries / 32 directory levels per snapshot. When
  full, configure a fresh directory rather than silently deleting history.
- Tampered snapshots, duplicate invocations, symlinks, or mixed project
  identities fail closed; stale locks require manual inspection rather than
  stealing.

---

## Query a verified history archive & offline dashboard

Query a single metric across up to 30 distinct indexed commits (using report
timestamps, not Git commit dates). Both `report history` and top-level
`report-history` are supported:

```bash
harness-gate report history \
  --input .harness-gate/history/index.json \
  --output history-view \
  --policy coverage-floor \
  --subject SUBJECT_ID \
  --metric coverage.line \
  --last-commits 30
```

Combine latest overview, hotspots, up to 12 metric trends, and adjacent commit
observations into one offline HTML dashboard (both `report dashboard` and
top-level `report-dashboard` are supported):

```bash
harness-gate report dashboard \
  --input .harness-gate/history/index.json \
  --output dashboard \
  --subject SUBJECT_ID \
  --metric coverage.line \
  --metric risk.crap \
  --last-days 30 \
  --last-commits 30
```

Both commands validate every indexed publication, preserve explicit gaps for
unavailable or incompatible samples, never access the network or mutate history,
and never alter Core PASS/FAIL decisions.

---

## Explicit repository hooks

Core provides `harness-gate hook` (staged pre-commit check) and
`harness-gate verify --all` (pre-push check). Installing or removing Git hook
scripts is handled explicitly by GateProbes' external operator tool rather than
implicitly by `init` or `verify`:

```bash
gateprobes-operator hooks --core /protected/harness-gate --core-sha256 <sha256> install
gateprobes-operator hooks --core /protected/harness-gate --core-sha256 <sha256> status
gateprobes-operator hooks --core /protected/harness-gate --core-sha256 <sha256> uninstall
```

See [operator-lifecycle-migration.md](../operator-lifecycle-migration.md) for the
operator boundary.
