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
bash scripts/run_codex.sh python3 -m tools.qualification_development local ordinary-native-power
```

The planner considers tracked additions, changes, deletions and untracked files.
It suggests the full local inventory for an unmapped change. Use `local --help`
to see the selectors. `ordinary-completion`, `ordinary-native-power` and
`root-retirement` run independent fault matrices from the inherited authority
test. `ordinary-lifecycle` runs the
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

For a GitHub manual run, `s21_diagnostic_case` selects the named cases and
`s21_diagnostic_reuse_run` optionally identifies a completed run on the same
source lineage that actually built the compositor. The build job checks the
GitHub archive digest, every candidate file, pinned SDK identity, build mode
and complete compositor input key before binding the bytes to the new source.
It retains the original run, attempt, source and artifact digests. The Rust
session runtime is built from the current source, and the diagnostic executes
in a fresh guest with independent verification. Complete Level A and other
qualification routes require the original exact-source build.

## Replay and reporting

Native runs write a private report, a filtered progress log and a structured
trace per boot. The report includes the source SHA, input digests, boot IDs and
whether independently observed ordinary completion was reached before a later
failure. A successfully verified case also retains the original observation
inside a development-only replay file.

The Root and compositor replacement cases and the archive capacity case
require an additional `adopt-released-state` receipt after `complete-released`.
Control verifies the live predecessor and reads back its committed Keep
history before the fixture replaces a service. The runner checks scanout
again at that boundary. The replacement must independently validate the
history and obtain fresh authorization for its own effects.

```bash
bash scripts/run_codex.sh python3 -m tools.qualification_development replay /path/to/boot-1/progress.log
bash scripts/run_codex.sh python3 -m tools.qualification_development replay --observation /path/to/boot-1/observation-replay.json
```

Progress replay decodes the retained event order and timings. Observation replay
reruns the deterministic case verifier from the same clean Git revision using
the retained observations and input bindings. Use a fresh guest to measure
scheduling, event delivery or device behavior again. A blocked host or a replay
supplies no fresh native evidence.

### Original restoration on a fresh boot

Replay reports `original_restoration` when the guest attempts finalization.
If `event_limit_reached` is true, the event list holds only the first 512
accepted events. For longer raw guest `.stderr` files, replay computes the
timing summary separately using the benchmark's closed filter. A local
`progress.log` is already filtered and cannot recover discarded events.
A capped progress log, a partial last line or a timing stream that itself
reaches 512 events leaves the measurement incomplete.
Guest journal timestamps measure successive steps, including IPC and the gaps
between calls. Runner durations measure host work on a separate clock. The
three host KMS checks already fall inside the corresponding guest gaps. Never
add them twice or subtract a host timestamp from a guest timestamp.

The following engineering targets are in milliseconds. They reserve 200 ms
within the original 2,000 ms handoff ceiling. A shorter inherited expiry wins.
Each observation and durable readback must still succeed within its own window.

| From retirement preparation through completion | Target | Included work in order |
| --- | ---: | --- |
| Prepare | 270 | Fresh inspection 145, binding and persistence 5, dispatch and reply 120 |
| Reserve | 260 | Fresh inspection 145, binding and persistence 5, dispatch and reply 110 |
| Spend | 365 | Fresh inspection 145, binding and persistence 5, dispatch and reply 215 |
| Three transitions | 195 | 65 each after prepare, reserve and verified spend, including independent host KMS |
| Two independent inspections | 440 | 220 each after spend and before completion preparation |
| Completion preparation | 10 | Bind the retained proof, persist, reauthorize and recheck clocks |
| Transfer and completion | 260 | Attest 5, fresh Root and frame comparison 75, grant 40, reattest 5, owner transfer 100, ACK checks and Root readback 25, Control checks 10 |

Each inspection budgets 5 for history, 20 for Root, 50 for the joined live
reads, 45 for the first frame read, 5 for comparison, 45 for the independent
second read, 20 each for fresh Root and protection, and 10 for reconciliation
and proof retention. The adapter reports whether at least 200 ms remained
after transfer readback, using the earliest live clock limit. Journal deltas
alone cannot prove this margin.

The report also covers both protected reviews (60,000 each including setup),
restoration and its retirement (1,500 each), and finalization after review
(1,000). Following the handoff, the targets are 1,000 for native power
retirement, 1,200 for Root power retirement, 1,000 for state commit, 1,600 for
current commit, 1,000 for current verification, 1,600 for final retirement and
1,800 for release. Allow 200 per transition outside the handoff. This gives
13,600 from the finalization review through final release within the existing
15,000 ms window. Measure the final host scanout separately against 200 and
retain the runner's overall duration through independent verification.

Only the interpreter setup, request-local peer selection and decoding of a
single authenticated input can be shared. All observations, peer attestations,
grant uses, clock checks and post-ACK scans remain live. A missing edge leaves
its cost unknown. Repeated or reordered stages invalidate the breakdown.
Compare complete traces from repeated fresh boots of the same revision with
independently verified results before widening the run. These budgets do not
authorize a transition or contribute to acceptance.

### Benchmark repeated original restorations

Select every focused GitHub KVM attempt for
`compositor-loss-original-restoration` on one exact commit, including failures.
Use a clean checkout of that revision. Keep inputs outside the source tree
or in an ignored private artifact directory.
Retain the raw GitHub artifact API response and the original ZIP for each
`linura-s21-case-diagnostic-<sha>-attempt-<n>-unqualified` artifact. For
example, with two selected artifact IDs and the full revision in `SOURCE_SHA`,

```bash
umask 077
for id in "$FIRST_ID" "$SECOND_ID"; do
  gh api "repos/linura-org/linura/actions/artifacts/$id" > "$id.json"
  gh api "repos/linura-org/linura/actions/artifacts/$id/zip" > "$id.zip"
done
bash scripts/run_codex.sh python3 -m tools.qualification_development benchmark \
  --source-sha "$SOURCE_SHA" \
  --artifact "$FIRST_ID.json" "$FIRST_ID.zip" \
  --artifact "$SECOND_ID.json" "$SECOND_ID.zip"
```

The offline report checks each archive digest against the supplied metadata,
the exact source, and the observation digest and boot ID against the retained
case verifier output. It runs the canonical single-case verifier again in a
private directory with the original observation bytes and all declared build
bindings, including separate fault builds when present. Its full result must
match the retained verification. It rejects duplicate attempts, archives and verified
boots. The cohort requires identical prepared image, compositor, integration,
observer, Authority, replacement Authority and executor digests. Each staging
tar has its own verified digest because staging timestamps can change. Hosted
runner hardware and load can vary. The tool cannot authenticate a local copy
of GitHub metadata or detect attempts omitted from the input.

`complete_traces_only` reports milliseconds for the runner's full restoration,
guest lifecycle, review through release, handoff, every guest interval and
each host KMS check. It splits handoff at `transfer-owner`, targeting 1,665 ms
from `prepare-begin` through that marker and 135 ms from there through
`completion-checked`. It counts explicit transfer margins of at least 200 ms
among measured boots. The
median averages the middle pair for even counts. The p95 and p99 use the
one-based nearest rank `ceil(p × measured_boots / 100)` in ascending order.
The worst observed value is the maximum. Small samples may yield the same
maximum for both percentiles. These statistics describe only the supplied
complete traces. They cannot establish reliability or predict unseen tails.

An empty case and verifier output counts as one failed or unverified attempt
with no verified boot. That attempt and every incomplete or inconsistent
trace count toward `censored_attempts`. Any censoring returns exit code 1
even when other traces are complete. With zero measurements the summary is
`null`. Binding mismatches reject the pool. Keep reports private and retain
the original artifacts. No benchmark or replay supplies qualification evidence.

The existing [S21 qualification workflow](../.github/workflows/v010-shell-runtime-qualification.yml)
runs the final integrated Level A matrix. Level B and Level C remain future
work requiring their respective devices and infrastructure.
