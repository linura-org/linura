# Codex development across Linura

Codex can contribute to every repository area through the same reviewed contracts
and canonical gates as other contributors. Repository preparation makes the tools
discoverable; it does not grant production access, publish evidence, certify a
physical workstation, or increase an agent's authority.

Use [Development workspaces and storage](development-workspaces.md) for persistent
per-task checkouts, editor extension hosts, build-output isolation and safe
retirement. Keep source worktrees and useful handoff/recovery records outside
ephemeral `/tmp` storage; do not share one globally inherited Cargo target across
independent tasks or nested snapshot checks.

The shared [editor tasks](../.vscode/tasks.json) invoke the existing commands
without installing tools. The canonical task is gated on preflight, the
non-mutating `python3 tools/development_workspace.py outputs` check and an
authority-test host check that reports UID-remapped ownership before running the
test suite. Tasks remove inherited Cargo output overrides only for their child
processes; they do not repair the parent editor/container. Volume inspection and
any physical migration remain separate operator work, never native qualification
evidence.

## Prepare the environment

For explicit host preparation across Ubuntu 24.04/26.04 and Arch Linux, use
[native development preparation](native-development.md). Its read-only plan and
explicit prepare/maintenance commands map all existing profiles to native
dependencies, provision private Python/Node/Pyright and reuse the canonical
bootstrap below. ArchISO still requires an Arch builder. Doctor/preflight remain
read-only; ordinary delegated tasks do not run preparation automatically.

Configure these commands in the environment's setup and maintenance fields:

```bash
bash scripts/setup_codex_environment.sh --bindings
bash scripts/maintain_codex_environment.sh --bindings
```

Both resolve the repository root from their own path. Maintenance reruns the
idempotent pinned setup for the selected checkout, fetching its locked Cargo
graph. Core setup also provisions the repository-pinned, hash-locked Ruff
environment used by the canonical gate. The optional `--bindings` additionally
installs the existing hash-locked Python build requirements, including pip, into
`$HOME/.local/linura-tools/python`; neither environment changes the host Python. Core setup publishes a private, verified `$HOME/.local/linura-tools/python312/bin/python3` symlink to an existing Python 3.12. Task wrappers and preflight select it first on `PATH`; no task-time installation, global system Python replacement or silent fallback to a newer interpreter occurs.
Every bindings setup/maintenance pass clears and recreates that isolated build
environment before installing from the hash-locked requirements.
This intentionally discards undeclared packages and partially installed caches;
the doctor checks the lock digest and exact installed distribution set. No
task-time installer, `latest` tool selection, shell
startup-file modification, or repository credential is needed.

An optional pinned Rust/Qt component build instance is now specified in the
[reviewed development-container recipe](../tools/codex/container/README.md).
The package graph, source-image identity, Ubuntu snapshot and complete
installed package fingerprint are fixed inputs; after creation, the canonical
setup provisions the declared Rust 1.98.0 toolchain and Cargo lockfile.
Strict preflight and `doctor --profile shell` check different things:
Rust/lint/offline dependency pins versus Qt's actual CMake/SDK modules.
A missing Qt SDK or editor QML runtime is a blocked component check, not
evidence that host or native workstation qualification has passed.

The environment owner must supply Linux x86_64, glibc >= 2.17, Python 3.12 with
venv support, Bash, curl, Git, SHA-256 tooling, tar, a working C linker, and the
standard text tools used by the scripts. Setup provisions the declared rustup,
Rust, rustfmt, Clippy, cargo-audit, actionlint and Ruff versions. Configure setup-phase
network access to the tool/dependency origins listed in
[development infrastructure](development-infrastructure.md), including `pypi.org`
and `files.pythonhosted.org` for the hash-locked Ruff wheel and optional binding
build environment. Task-phase offline Cargo checks
remain possible after preparation. A fresh security audit needs a current RustSec
advisory database and its own network access; cached dependency availability is
not a fresh security audit.

Use only the minimum repository/app permissions needed for the assigned task.
GitHub access, account-level environment selection, network policy, base-image
packages and external runners are operator configuration. Committing these files
cannot activate those settings. Do not add production, release, R2, personal SSH,
or fleet credentials to an ordinary coding environment.

## Inspect capabilities before work

Before starting a milestone or reusing an old checkout, run
`python3 tools/development_drift.py`. It inventories source drift without fetching,
switching branches or discarding work. See [source drift inspection](development-drift.md)
for exit codes, privacy boundaries and reviewed resolution steps. Follow it with
the readiness and qualification checks below; source alignment alone does not
establish a prepared host or a completed prerequisite slice.

For a separate local instance, the repository-defined
[isolated development base](../tools/codex/container/README.md) supplies
snapshot-pinned prerequisites and uses the same canonical setup/tool locks.
Create it explicitly rather than repairing a host or an active task environment.
Its readiness and builds are development checks, not qualification evidence.

```bash
python3 tools/codex/doctor.py --profile core
python3 tools/codex/doctor.py --profile editor --json
python3 tools/codex/doctor.py --all  # complete inventory, not default readiness
bash scripts/preflight_codex_environment.sh
python3 tools/development_workspace.py authority-host
# Only for the Ubuntu v0.9 recovery test profile:
python3 tools/development_workspace.py authority-host --recovery-profile ubuntu-v09
```

The doctor aggregates missing and incompatible prerequisites instead of stopping
at the first missing tool. It verifies the private pinned Python 3.12 selection
created by setup, **not** the host Python used to launch the doctor. Thus
a newer default system `python3` can run this diagnostic without creating a
false missing-Python result. A missing, replaced, unsafe or wrong-version
private selection still fails; setup must be run in the prepared environment.
If the base host has no Python 3.12, supply it as an explicit host prerequisite
before running setup. Neither the doctor nor a failed preflight installs it,
alters system Python or treats a container as native qualification.
For a missing local pin, first run `python3 tools/codex/doctor.py --profile core
--json` to inventory failures, then `bash scripts/setup_codex_environment.sh`
(or the optional isolated development recipe), and finally rerun strict
`bash scripts/preflight_codex_environment.sh`. A failed setup or preflight
remains a blocked gate. It performs bounded, non-installing probes and emits
only named check results and fixed remediation text. It always includes the core
profile. Nonzero status means the selected readiness profile is incomplete.

On an already provisioned host, refresh dependency inputs when switching to a
checkout with a different lockfile or after cache eviction. Run this during
environment maintenance with the same `CARGO_HOME` the task will use.

```bash
bash scripts/maintain_codex_environment.sh --cargo-inputs-only
bash scripts/preflight_codex_environment.sh
```

An unset or empty `CARGO_HOME` selects `$HOME/.cargo`. A relative value is
resolved from the workspace root. Maintenance uses Cargo's existing cache and
verifies all locked inputs, including target-specific dependencies such as
`sqlite-wasm-rs`. A complete warm cache passes offline. For a checksum failure,
stop processes using that cache and remove only the reported archive and its
matching extracted crate directory before rerunning maintenance. A lockfile
resolution failure requires inspecting the manifests and lockfile.

`--all` inventories all profiles, including editor, VM, visual and the separate
Arch image-builder requirements; an ordinary coding container is not expected to
satisfy all of them. The editor profile validates QML runtime imports and actually
starts the selected SDK's `qmlls --help`, exposing unresolved shared-library
failures that file-presence checks miss. The JSON report explicitly sets
`qualification_evidence` to false.

Generic `authority-host` checks ownership and temporary-directory semantics
without requiring Ubuntu's package manager. The explicit `ubuntu-v09` recovery
profile additionally requires the root-owned `/usr/bin/apt` used by that
qualified recovery contract; this prerequisite is not portable recovery support
or a requirement for every Linux development host.

If `authority-host` reports UID-remapped system files or an unsafe temporary
root, do not repair the active host or weaken the Rust checks. Run the affected
tests in the repository's [isolated development
base](../tools/codex/container/README.md#host-sensitive-authority-tests), whose
native root-owned sticky `/tmp` and system executable ownership are checked before
the test command. Do not replace that `/tmp` with a user-owned bind mount or
tmpfs.

### Complete profile-scoped diagnosis

`doctor` emits a backward-compatible `ready` boolean and a per-check `status`
of `ready`, `missing`, `incompatible`, or `unverified`. A command that
fails, times out or has ambiguous results is **unverified**, not evidence that a
package is absent. A present but wrong-version tool is incompatible. An
unavailable command or toolchain may be missing. Neither a nominally ready
profile nor an optional container qualifies native workstation behavior.
The `vm` profile does not launch `tools/vm.py doctor` unless `core/python`
has first validated the exact setup-owned private Python 3.12 interpreter; an
invalid replacement remains `unverified` even if it could exit successfully.

```bash
python3 tools/codex/doctor.py --profile core --json
python3 tools/codex/doctor.py --profile shell --json
python3 tools/codex/doctor.py --profile editor --json
python3 tools/codex/doctor.py --profile bindings --json
bash scripts/preflight_codex_environment.sh --full
```

Core verifies the pinned private Python choice, source Rust toolchain contract,
installed GNU Rust toolchain, conflicting `RUSTUP_TOOLCHAIN` overrides, rustfmt,
Clippy, Ruff, cargo-audit, actionlint and the **offline** locked dependency graph.
An offline Cargo metadata failure is not automatically attributed to a missing
cache: investigate the selected checkout, pin and cache without fetching during
the task. The shell profile separately checks CMake, Ninja, C++ and individual
Qt 6 modules; their versions must agree. Editor checks the selected `qtpaths6`
SDK against those modules, then checks QML runtime imports and a runnable
`qmlls`. A coherent SDK is necessary but does not establish successful CMake
compilation. Build and test the actual components in the prepared host-native SDK, or in
the optional isolated instance documented by #244 if the host cannot safely
satisfy the prerequisites. Neither choice replaces independent native
qualification.

The `core` profile intentionally does **not** require Qt, QML, QEMU or an Arch
image builder. The `shell`, `editor`, `bindings`, `vm`, `image` and `visual`
profiles apply only when their capabilities are needed. `--all` remains a
non-qualifying inventory, not a universal readiness requirement.

The strict preflight also validates workflow semantics, exact active GNU Rust
toolchain, rustfmt/Clippy availability, and the locked offline dependency graph.
It compares tracked source, index entries and HEAD before and after verification.
Existing work-in-progress edits are preserved and accepted; a check that changes
that state fails. This verifies non-mutation rather than requiring every task
checkout to remain clean. Untracked output is outside this tracked-source check.
Setup uses the same invariant. A task may diagnose a mismatch and run independently
available checks, but must report blocked gates and must not silently install or
substitute tools to make them appear passing.

## Work and verify

Setup exports do not persist into every task shell. The explicit wrapper exposes
the configured Cargo home and local tools without editing shell startup files:

```bash
bash scripts/run_codex.sh cargo xtask check
bash scripts/run_codex.sh cargo test --locked -p linura-control
bash scripts/run_codex.sh python3 -m unittest discover -s tests/tooling -p 'test_*.py'
```

The wrapper forwards argument arrays directly and keeps the caller's permissions.
It is developer tooling, not a product execution interface. It resolves the
repository root so these commands also work when invoked by absolute path from
a nested directory. Scoped `AGENTS.md` files route specialized work to existing
task guides; root instructions and explicit user scope still apply.

| Area | Readiness profile | Verification and limits |
| --- | --- | --- |
| Rust domain/control, adapters, SDK, executors, verifiers | `core` | `cargo xtask check`; affected crate tests and authority/adversarial guides |
| Tooling, contracts, schemas, documentation, workflows | `core` | Repository validators, tooling tests and pinned actionlint; Security and CodeQL remain separate CI gates |
| Qt/QML shell and shared UI | `shell` | CMake >= 3.24, C++20 compiler and Qt >= 6.4 Core/DBus/Qml/Quick/QuickControls2 development packages; build both CMake projects, then the graphical qualification lane |
| Qt/QML language intelligence | `editor` | Shell prerequisites plus QtQuick/Controls/Layouts runtime imports and a runnable matching SDK `qmlls`; apply the inspector's namespace-local settings and verify actual editor activation |
| Python binding/build | `bindings` | Binding tests with `PYTHONPATH=bindings/python/src`; hash-locked isolated wheel build below |
| Disposable guests | `vm` | Preserve `python3 tools/vm.py doctor`; QEMU/SSH and exact image/profile/source evidence; KVM optional where the lane permits TCG |
| ArchISO packaging | `image` | Separately provisioned Arch builder, mkarchiso/releng and shell build dependencies; `python3 tools/image.py doctor` before real builds |
| Visual comparisons and recordings | `visual` | ImageMagick compare and FFmpeg/ffprobe prerequisites; real capture/comparison/interaction evidence remains required |
| Physical Level C | External maintained workstation | Enrollment, fixture/GPU/display/input/accessibility and independent Q11 evidence; a cloud container or VM cannot satisfy this |

The inventory checks prerequisite availability, not complete support of arbitrary
QEMU topologies, FFmpeg codecs, GPU drivers, C++ features, running compositors,
Quickshell imports or session services. Those are proved by the applicable real
builds and qualification workflows. Never install a second unpinned desktop stack
in a coding container as a substitute for the pinned graphical guest substrate.

S17's native Polkit/GLib, compositor and protected-input expectations are
bounded by the [workstation qualification contract](../contracts/v010-workstation-acceptance.toml) and [ADR 0042](adr/0042-s17-session-security-and-power-authority.md).
The [isolated Codex development environment](../tools/codex/container/README.md)
does not provide a separate native-auth builder or confer authorization to a
host session. It leaves host and existing environment unchanged, mounts source
read-only, drops capabilities and has no host/session sockets. Its readiness
checks and component builds are **not native qualification evidence**; they
cannot replace the canonical Qt/Wayland/Polkit native tests, the real
Arch/Hyprland guest, or maintained physical-workstation acceptance.

Build the Python wheel offline after `--bindings` setup:

```bash
"$HOME/.local/linura-tools/python/bin/python3" -m pip wheel \
  --disable-pip-version-check --no-index --no-deps --no-build-isolation \
  --wheel-dir .artifacts/python-wheel ./bindings/python
```

## Account-side integration acceptance

Repository scripts cannot enable Codex, install its GitHub integration, select a
cloud environment for this repository, or grant review/write permissions. The
operator must confirm the following separately before claiming end-to-end Codex
compatibility:

1. Select the intended Codex environment for `linura-org/linura`; configure its
   setup and maintenance commands above, its base-image prerequisites and the
   narrow setup-phase network policy. Confirm a new task runs preflight and the
   canonical offline gate in a separate task shell.
2. Confirm the connected GitHub integration can read the assigned pull request,
   submit review findings and, only when authorized, update its existing head
   branch. Preserve native branch protections and the user's PR scope.
3. On a disposable draft PR, test the actual review-and-address flow: request a
   review, observe comments tied to the current head, address findings on the
   *same* PR, verify thread resolution, then request a new exact-head review
   after gates pass. Confirm the workflow neither creates a duplicate PR nor
   treats old-head feedback as a review of new code.
4. Check any specialized shell, VM, Arch image or physical qualifications in
   their actual supported environment. Readiness diagnostics and a passing
   Ubuntu coding-container job do not substitute for these executions.

These are operator acceptance steps, not CI assertions. Product-side review,
feedback and address controls depend on the Codex/GitHub connection and its
permissions; adding `AGENTS.md` guidance or making setup succeed does not make
those controls available by itself. Do not add a broad repository-write token
or production credentials to make an unavailable control appear functional.

## Required validation gates

`cargo xtask check` is canonical and enforces pinned `ruff check .` and `ruff format --check .` in addition to Rust formatting, but `cargo-audit` and Rust CodeQL are
separate native checks and must also succeed on the exact PR. Inspect
`python3 tools/check_validation_gates.py --json` for the machine-readable
critical-path routing inventory; readiness is not qualification evidence.
The stdlib-only routing checker decodes supported quoted YAML control keys and
rejects unsupported escapes, noncanonical mapping keys, YAML merges, anchors,
aliases, tags and explicit mapping syntax in audited workflows; executable shell
blocks remain opaque. Action `uses` values in audited workflows must be
inline scalars: folded, literal, tagged, anchored, aliased or absent
references are rejected rather than silently omitted from the exact-source
audit. Quoted inline action references are decoded and canonicalized before
counting checkouts, including escape sequences that otherwise conceal a second
checkout. All protected specialized qualification lanes reject inherited run
defaults, and required jobs prohibit unapproved step-shell overrides.
Required qualification steps reject arbitrary conditions and failure suppression;
only explicitly reviewed cleanup, v0.9 full-lane and reusable v0.10
cache-miss conditions are accepted.
Every workflow job that executes checked-out repository code must first run an
unconditional isolated toolchain validator, including jobs in newly added
workflows and helpers written in non-shell languages. Known pin consumers load
the validated fields; other jobs use validation-only mode. Source authentication
that must precede repository execution remains before this validator and is
bound to an exact reviewed job-specific prefix. A modified prefix cannot fall
back to the ordinary checkout rule. Main-source validation requires an explicit
job-level `SOURCE_SHA: ${{ inputs.source_sha }}` binding; missing or rebound
declarations fail closed. The few checkout-free API handoffs and
sealed-artifact upload jobs are bound to their complete reviewed job bodies;
adding a local helper invalidates that exception. Local reusable-workflow calls
must target present, callable workflows and form an acyclic graph.
Validation steps have unique `toolchain_data` IDs. Status-override cleanup and
diagnostic steps require that validation outcome to be `success`, so they still
run after later failures but cannot execute rejected configuration. Later
checkouts cannot replace validated files; the evidence-admission job's separately
rooted data-only checkout is bound to its complete reviewed step.
Protected jobs also require the reviewed hosted runner without
containers or services. Workflow, job and step environments accept only the
reviewed data-variable names in `TOOLCHAIN_DATA_ENV_KEYS`; introducing a new name
requires an explicit security review. Startup variables have only their reviewed
empty-clearing exception. Exported Bash functions, interpreter/native-loader
overrides and unknown ambient controls cannot precede or replace validation.
Environment maps must be inspectable block mappings with literal, unique variable
names: whole-map expressions, flow maps, aliases, merges and nested maps fail
closed. Literal shell/data blocks remain opaque rather than being interpreted as
workflow metadata. This is a conservative supported workflow grammar, not a
general YAML or shell interpreter.
A new subsystem must update its qualification routing instead of accepting
an omitted trigger as success.

## Review and handoff

The [canonical pull-request qualification sequence](development-infrastructure.md#pull-request-qualification-sequence) is the single source for stage order. During implementation, perform a **regression-impact review** of existing consumers, assertions, tests, fixtures and qualification routes. Complete the architecture/code/adversarial **internal-review record** in the PR template before compacting; an unchecked item or unavailable gate stays pending, and a checkbox is not qualification evidence.

Implement → internal architecture/code/adversarial review → fix findings → compact
to one clean commit → run full gates → request Codex review → fix genuinely new
findings → merge only when green. A missing dependency or unexecuted gate is
reported as blocked, not passed. Keep existing PRs untouched unless assigned.
Use a draft while required validation is incomplete; do not request final Codex
review or merge on incomplete evidence.

The fresh-environment CI lane exercises setup, maintenance, a separate task
process, the offline canonical gate and the offline Python wheel build in an
isolated home. It supplements canonical CI, Security, CodeQL and the applicable
VM/graphical gates; it replaces none of them.

Official guidance: [AGENTS.md discovery](https://developers.openai.com/codex/guides/agents-md)
and [Codex Cloud setup and maintenance](https://developers.openai.com/codex/cloud/environments).
Keep root and scoped instructions small enough for the configured discovery
budget; guides linked from them must be read when their area is changed.
