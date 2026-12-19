# Focused development qualification

Use focused diagnostics while correcting a defect. Run the complete required
qualification on the final exact source before review and merge. The development
runner emits `qualification_evidence: false`, and the repository quality gate,
Level A workflow and independent native acceptance criteria still apply.

## Local checks

```bash
bash scripts/run_codex.sh python3 -m tools.qualification_development plan --base origin/main
bash scripts/run_codex.sh python3 -m tools.qualification_development local observation-deadlines kernel-events --jobs 2
bash scripts/run_codex.sh python3 -m tools.qualification_development local ordinary-completion root-retirement
```

The planner considers tracked additions, changes, deletions and untracked files.
It suggests the full local inventory for an unmapped change. Use `local --help`
to see the selectors. `ordinary-completion` and `root-retirement` run independent
fault matrices from the inherited authority test. `ordinary-lifecycle` runs the
entire inherited handoff scenario. The focused selectors are compiled only into
the development test binary, so the inherited guest retains its exact test
inventory. The journal selector exercises corrupt and
torn SQLite files. The kernel selector replays synthetic connector observations
and exercises the local transport fixture. Native C++ tests cover display
transactions, including disable and mirror. Tests that use local Unix sockets
need a host or sandbox that permits them.

Local checks accept a dirty development tree, record its status and report
passed, failed, blocked or unexecuted selectors. Several checks can overlap.
Cargo serializes work on a shared target directory. CMake uses a private build
directory for each invocation. Reports include wall-clock durations so warm
and cold feedback can be compared on the same host.

## Focused S21 on KVM

Use a Linux x86-64 KVM host with dedicated Linura storage, the repository-pinned
development toolchain, QEMU's D-Bus display backend and the existing VM
prerequisites. Prepare the development host using
[the VM guide](../agents/skills/vm-acceptance.md) and
[the storage guide](development-workspaces.md).
The runner requires a clean checkout for each native case. Prepare the base
images once per substrate recipe. Preparation fetches digest-pinned upstream
bytes and packages from the pinned Arch archive.

```bash
bash scripts/run_codex.sh python3 -m tools.qualification_development s21-prepare
bash scripts/run_codex.sh python3 -m tools.qualification_development s21 --list
bash scripts/run_codex.sh python3 -m tools.qualification_development s21 kernel-connector
bash scripts/run_codex.sh python3 -m tools.qualification_development s21 unlocked-two-output-apply-keep --repeat 3
bash scripts/run_codex.sh python3 -m tools.qualification_development s21 layout-disable
bash scripts/run_codex.sh python3 -m tools.qualification_development s21 layout-mirror
```

Each invocation selects one case from the existing inventory. A repetition
uses a new guest boot, identity and cloud-init seed. QEMU writes to a disposable
snapshot over the verified read-only runtime image. The runner compares the
image digest before and after the case, verifies runtime and observation
bindings, and checks for duplicate boot IDs across repetitions. Same-host
native runs are serialized because the existing observer requires the fixed
loopback SSH port. Independent KVM hosts can run cases concurrently.

The SDK and Arch runtime caches are keyed by their build recipes and verified
before reuse. The compositor cache includes the source tree, canonical fixture
bytes, pinned archive, build tools and SDK digest. Reuse across commits requires
identical build inputs and verified artifact bytes. The report records the
original build's source SHA and whether its bytes were reused. The Rust target
directory reuses dependency outputs, invalidates explicitly changed packages,
and clears its cache when a change falls outside known Cargo packages. Each
native run assembles a fresh source-bound bundle, and each boot stages and
verifies the runtime inside the guest.

## Replay and reporting

Native runs write a private report, a filtered progress log and a structured
trace per boot. The report includes the source SHA, input digests, boot IDs and
whether independently observed ordinary completion was reached before a later
failure. A successfully verified case also retains the original observation
inside a development-only replay file.

```bash
bash scripts/run_codex.sh python3 -m tools.qualification_development replay /path/to/boot-1/progress.log
bash scripts/run_codex.sh python3 -m tools.qualification_development replay --observation /path/to/boot-1/observation-replay.json
```

Progress replay decodes the retained event order and timings. Observation replay
reruns the deterministic case verifier from the same clean Git revision using
the retained observations and input bindings. Use a fresh guest to measure
scheduling, event delivery or device behavior again. A blocked host or a replay
supplies no fresh native evidence.

The existing [S21 qualification workflow](../.github/workflows/v010-shell-runtime-qualification.yml)
runs the final integrated Level A matrix. Level B and Level C remain future
work requiring their respective devices and infrastructure.
