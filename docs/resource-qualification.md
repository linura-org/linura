# Measuring resource requirements

**Design proposal.** This refines the existing [hardware evidence](hardware-validation.md)
and [Stable resource bounds](development-plan.md).
It supplies no measurements, new runner defaults, support entries or additional PR gates.

## What a minimum means

Start with the work the user needs to complete. A headless gateway must be able to
update and recover unattended. A workstation must also remain operable during a
display change, including protected input and restoration. A successful boot or
a low idle footprint answers neither question.

For each claim, freeze the source and installed candidate, exact PlatformProfile,
architecture, hardware and driver assumptions, required capabilities, workload
mix and concurrency, initial state, operating limits, fault cases and pass rules.
Keep a qualification environment's identity separate. Measure the whole target
system and Linura's incremental costs separately from build, host, controller,
capture and verification costs. Include temporary peak space during installation,
upgrade, migration and rollback. Specify usable as well as provisioned capacity.

| Operating point | What to establish |
|---|---|
| Below the proposed minimum | Locate failures. Check bounded refusal, honest unknown outcomes and recovery wherever execution is possible. Record inability to start separately. |
| Candidate minimum | Complete all required workflows, adverse cases and recovery repeatedly within budgets and with the specified reserve. |
| Typical | Establish responsiveness, useful throughput, idle cost and long-running stability for the expected workload. |
| High capacity | Increase concurrency and working set to find contention, saturation, unfairness, leaks and diminishing returns. Report the tested upper range. |

## Initial experiments

These are starting points for diagnostic sweeps. They are neither new machine
classes nor qualified hardware. Use logical guest CPUs, binary memory units and
provisioned disk GiB here. Record architecture, CPU model, effective quota,
storage medium, swap, graphics and device requirements separately. Physical
runs also report actual core topology and available capacity.

| Candidate | CPUs | RAM | Disk (GiB) | First question |
|---|---:|---:|---:|---|
| Extreme constraint | 1 | 512 MiB | 4 | Can a minimal image fit, start or report a bounded failure? |
| Minimal edge | 1 | 1 GiB | 8 | Can offline local control and recovery coexist? |
| Standard edge | 2 | 2 GiB | 16 | Can an interrupted update recover unattended? |
| Minimal desktop | 2 | 4 GiB | 32 | Can a session restore its display under load? |
| Standard desktop | 4 | 8 GiB | 64 | Does user input remain responsive during background work? |
| Workstation | 8 | 16 GiB | 256 | Do concurrent workflows retain bounded latency? |
| High performance | 16+ | 64+ GiB | 1024+ | Where do throughput and fairness deteriorate? |

Resolve every open-ended row to finite limits before admission. Choose server
points from declared service load, storage, network and remote recovery needs.
If a required image or device cannot fit, retain the reason. Never trim the
required workflow or silently increase a limit. A new workload needs its own row.

Initially allocate **discretionary diagnostic attempts** 15% below minimum,
40% at candidate minimum, 30% typical and 15% high capacity. Use a provisional
floor until measured. Review the mix against failures, gaps, cost and available
fixtures. Record deviations. These weights do not sample, prioritize away or
replace any mandatory case. Budget each attempt and the overall campaign.

## Finding and defending a floor

1. Establish a reproducible baseline on an eligible target. Freeze a finite
   search grid, trial order or seed, cold and warm resets, repetitions, soak
   duration, measurement error, absolute budgets and permitted regression
   against a named baseline **before** looking at the candidate's results.
2. Vary one limit at a time to locate boundaries, then test the combined
   configuration, neighboring lower points and adverse combinations. For
   example, a pass at 2 CPUs / 8 GiB and another at 4 CPUs / 4 GiB say
   nothing conclusive about 2 CPUs / 4 GiB. Repeat unexpected reversals.
3. For comparable hardware and identical work, keep every passing configuration
   for which no tested passing alternative uses no more of every resource and
   less of at least one. Report tradeoffs, nearby failures, missing points and
   uncertainty. With gaps, describe only the lowest passing points tested.
   Never infer continuous support, monotonic scaling or a universal minimum.
4. Confirm each proposed supported floor on the required evidence tier with
   the full applicable matrix, including restart, sustained use, adverse cases
   and restoration. Repeat after relevant candidate, driver, workload or
   profile changes. Publish only the reviewed release scope through existing
   [support governance](hardware-validation.md#profile-qualified-support).

Keep exploratory sweeps separate from confirmation. Freeze the chosen
points and acceptance rules, then repeat on fresh runs with independent
resets. Treat repeated requests on one boot as correlated. Report both
the number of independent runs and the work within each run. Preserve
failed trials even if the next configuration passes. A new tuning choice
needs fresh confirmation.

## Acceptance and regression decisions

Use the existing case verifier and original deadlines. Before a resource claim,
its reviewed profile must define the accounting boundary, units, sampling,
aggregation, required sample size and uncertainty rule for each applicable metric.

| Question | Measurements |
|---|---|
| What does normal operation cost? | Idle and peak memory, sustained growth, CPU time per completed operation, swap, I/O, disk high-water mark, network bytes and energy per useful operation where measurable |
| Does useful work continue? | Offered versus completed work, latency distribution and worst deadline margin, queue age, cancellations, refusals, timeouts, errors and starvation by workload |
| Can it recover? | Minimum remaining reserve, lost or duplicate effects, verification and restoration time, unresolved operations, human intervention and time to stable service after pressure lifts |

Retain raw failures and denominators. Do not hide a timeout in a successful-only
percentile or credit lower consumption obtained by doing less required work.
Within a claimed operating range, a missed hard deadline, unsafe effect,
missing required recovery or breached budget fails the affected claim.
Below it, judge the declared safe-failure behavior separately. A safe refusal
cannot qualify the workload at that size. Missing instrumentation, altered input,
uncontrolled host pressure or uncertainty crossing a decision threshold leaves
the comparison unproven. Preserve independently observed failures in either
case. Reproduce regressions with matched controls before attributing cause.
A better mean cannot offset a safety failure. Unapproved exploratory budgets
remain diagnostic until adopted through the existing release contract.

## Adaptation under pressure

Test sudden and gradual loss, restoration, oversupply and repeated fluctuation
of CPU, memory, storage and connectivity. Include device removal/replacement,
power limits and thermal throttling on eligible fixtures. Combine failures at
reviewed cutpoints, including loss of a verification path after dispatch.
Test against the same work without pressure and with optional adaptation off.

- Before admission, budget verification, durable records and recovery first.
  Reduce optional work or defer new requests with a visible reason. Never
  silently remove required features from a supported scope.
- On a relevant change, invalidate affected assumptions and re-observe.
  Preserve plan and approval binding, independent verification, original
  deadlines and the [operation's authority path](operation-semantics.md).
  After ambiguous managed dispatch, reconcile before considering another
  attempt. If proof is unavailable, withhold success and surface uncertainty.
- Resume bounded work only after fresh evidence of sustained recovery. Test
  oscillation, stale capacity signals, cancellation and restart. Measure time
  to shed work, recovery delay, repeated switching and backlog fairness.
- Evaluate optional anticipation and reuse against fixed-policy and cold-history
  controls on held-out traces. Count false alarms, missed pressure, saved work,
  latency and retained-state cost. Include stale or poisoned history, reset and
  offline/no-model operation. History may suggest earlier preparation only.
  Any future retention needs review of ownership, expiry, size, removal and
  privacy. It cannot establish current facts, authorize effects or change gates.

**First diagnostic example.** Keep the prescribed S21 display case unchanged.
In a separately approved disposable variant, lower memory with CPU and disk
fixed, then independently vary CPU. Trigger pressure during pending confirmation
and observe the actual restored display and original restoration deadline on expiry. Record
when boot, review, verification or recovery first fails. A changed guest cannot
supply the official result, even when it passes.

## Diagnostic workloads

Apply these cases when a workload offers investigations. Reuse its case
verifier, declared operating range and acceptance rules above. A deterministic
offline fixture with synthetic providers can establish expected outcomes.
Repeat on the applicable real provider and hardware tier before claiming
isolation, latency or capacity. Never connect the fixture to live data.

### Contention and correctness

Hold inputs, resource limits and relevant source revisions constant. Compare
the foreground workload alone, with one investigation, with concurrent
investigations at the declared limit and with excess demand. Include a slow
provider and a blocked consumer. Measure foreground tail latency and deadline
misses, useful completions, starvation, provider calls, peak handles, queue
depth, charged memory and remaining recovery capacity. Count refused and
abandoned requests. Record the cost of instrumentation against a matched
control. Measure each case through cleanup and repeat to detect leaks.

| Perturbation | Required observation |
| --- | --- |
| Two compatible readers share work, then one cancels or loses consent | Delivery ends for that reader. The other completes within its own limits. Physical work is counted once and each reader stays within its allowance. |
| Two scopes cannot share, or a provider is replaced mid-read | No shared mutable session, cross-scope alias resolution, mixed evidence or interference with an interactive transaction or independent verifier. |
| Cancel the final reader during a stalled probe, restart during cleanup, then admit new work | Bound cancellation and reclamation time. Verify release or continued isolation and accounting. Unresolved cleanup cannot count as recovered capacity. |
| Drop a required sample, truncate output, compact context or substitute a citation to a different field | Preserve permitted references and explicit gaps. A required conclusion stays unknown until sufficient evidence is revalidated. Count lost coverage even if latency improves. |
| Pause for a human decision while other probes continue, then deliver a late reply | Preserve all hard limits and reject expired work. No late result or approval can revive the request. |

### Estimated and measured cost

Freeze the estimate, units, accounting boundary and assumptions before each
attempt. Match measurements to the same workload, revision, dependencies,
provider generation and attempt. Record CPU time, elapsed time, memory,
I/O and provider calls where applicable. Keep retries, failed attempts and
shared work visible. Use an independent observation of completion. Suppress
sensitive resource names, alias mappings and evidence contents in reports.

Report end-to-end elapsed time from admission through termination, queue
time, active processing and human decision intervals separately. Use a
monotonic clock within each clock domain. Calculate the critical path from
causal dependencies and measured intervals. Do not sum parallel spans or
subtract overlapping human waits from active work. Record exclusive wait
only when no eligible work can proceed. Only a declared active-work allowance may
pause during exclusive decision waits. Bound the wait independently.
Absolute deadlines, consent expiry, observation validity and resource
accounting remain in force. Unknown clock alignment leaves affected timings unknown.

As a fixture, overlap a 40 ms probe with a decision pending from 10 ms
to 70 ms, with no other work. Elapsed time is 70 ms and exclusive decision
wait is 30 ms. With an absolute deadline of 50 ms the decision arrives too
late, even if compute budget remains.

Report signed error (measured minus estimated), absolute error and tail
underestimation by operation and provider. Use relative errors only for
positive estimates. Keep absent predictions, incomplete traces and censored
timeouts in the denominator with separate counts. A missing span is never
zero. Compare matched runs across revisions and flag regressions against
predeclared tolerances. Evaluate prediction accuracy separately from hard
safety and resource limits. A correct estimate cannot excuse a missed
deadline or a false finding.

## Service continuity experiments

Apply only the rows relevant to the service's claimed update guarantees.
A local continuity claim needs no fleet environment.
Scope each result to the exact old and new builds, supervisor, configuration,
state formats, protocol, client mix and hardware profile. Record what may
pause, disconnect or require intervention. A listener accepting new clients
does not demonstrate that an existing session survived.

### Matched runs and independent observations

Replay the same offered load and fault schedule against unchanged service,
ordinary restart, bounded drain and each advertised replacement mode.
Use fresh fixtures and repeat both transition directions when supported.
Include a sustained mixed-version period, idle connections, slow and bursty
clients, a long-running operation, a growing backlog and a second update
while the first still has outstanding work. Vary concurrent groups and
group size independently. Hold one group at its deadline while another
can progress. For an atomic group, verify all resources change together.
For an ordered transition, verify each allowed intermediate state and
exclude conflicting use until the entire group is safe.

Use an independent client and the authoritative effect destination to
correlate synthetic request IDs, expected order, replies and durable effects
with the observed serving generation. Include refused, cancelled, late,
duplicated, unresolved and never-completed work in the accounting. Check
new arrivals and established sessions separately. Disable transparent
retries for the continuity test, then exercise the declared retry policy
with duplicate delivery. A retry that hides a disconnect still counts as
a disconnect. Keep secrets and production payloads out of evidence.

| Claim under test | Faults and observations |
| --- | --- |
| New work can enter | Force failed startup, a wrong endpoint, a full pending queue and simultaneous arrivals. Verify actual acceptance and completion, backlog loss and which generation served each request. |
| Existing work can finish | Expire the drain with an idle or blocked worker, a partial read, short write, half-closed stream or outstanding asynchronous operation. Check exact progress, order, deadlines and any explicitly permitted reconnect. |
| Protected sessions survive | Use disposable identities. Test incompatible peers, late enrollment, revocation, pending protected records and buffers just below, at and above the admitted cap. Verify peer identity, confidentiality and continuity independently. |
| Routing changes safely | Hold an exchange across expansion and reversal. Inject stale health, missing cohort samples and revoked approval. Check that each admitted exchange keeps one handler and external effects have one authorized owner. |
| Fleet exposure stays bounded | Disconnect a host in two rings, repeat an earlier approval and check the disruption limit in both failure domains. Treat unobserved work as unknown and block unsafe expansion. |
| Ownership changes safely | Interrupt before and after preparation, fencing, decision, activation and acknowledgement. Lose either process or the supervisor, duplicate a reply, retain an alias, reuse a process identifier and fail one coupled resource. Verify exclusion, bounded recovery and no blind replay. |
| Late effects are excluded | Hold a write in a downstream queue across revocation and attempt successor activation. Also apply a write but lose its reply. Check destination history and client results independently. Verify the declared fence or completed drain, and reject any stale or duplicate effect. |
| Partial transfers stay bounded | For a staged transition, transfer one member, lose the next acknowledgement and expire approval. For an atomic transition, interrupt participants on both sides of the decision. During uncertainty, prevent conflicting use. After resolution, allow only a verified, authorized owner to serve. Check deadlines on unrelated admitted work. |
| Restart and retirement are safe | Reboot before and after changing the restart default. Test a one-way schema change, old references, stale automatic restart, failed cleanup and an unavailable rollback image. Verify actual build and data readability after recovery. |

### Account for the whole workload

Drive a scheduled arrival trace independently of service completions so
a stall cannot quietly reduce offered load. Keep a separate closed-loop
run for clients that intentionally wait for a reply. Record scheduled,
actually sent, admitted and completed counts. Measure generator lag and
queueing separately. If the driver cannot produce the target load, keep
the failure evidence and withhold the capacity claim.

At the declared observation cutoff, give each logical request one
disposition under the workload contract. Reconcile the total with all
scheduled requests, including unsent work. Track delivery attempts,
responses, reconnects and destination effects separately. Keep late
resolution attached to the original request without erasing a missed
deadline. Check required multiplicity and order per operation, including
operations requiring no writes or several writes.

For example, one committed write followed by a lost response and a retry
can produce one visible reply and two durable writes. That fails a
single-write contract. A single durable write plus a late reply can pass
the effect check and still fail the deadline. If the destination is
unobservable, neither the reply nor a successful probe proves the write.

### Interpreting the measurements

Measure each session's pause from the last point it could make progress
until its authorized owner can resume. Independently measure client
round-trip time and total time from upgrade admission through verified
retirement or recovery. Report distributions including median, p95, p99,
maximum, sample counts and timeout counts where estimable. Record clock
sources and uncertainty. Report censored or unobservable intervals
separately. Anchor deadlines to the declared event, including waiting
before admission where applicable. Use monotonic durations within a clock
domain. Across hosts or reboots, report defensible bounds with uncertainty
instead of subtracting unrelated clock readings. An interval that straddles
a limit cannot establish a pass. Report each cohort and failure domain
before aggregation so a small stalled group cannot disappear in a fleet
percentile. A short pause may coexist with a long rollout.

Repeat at the proposed floor, typical load, saturation and below the floor.
Charge both generations, supervisor, queued work, descriptors, kernel
buffers, retained state, migration scratch, verification and recovery
reserve. Apply pressure during overlap and during acknowledgement loss. Inject
failure to persist the decision, exhaustion of the descriptor limit and
expiry of the original deadline during recovery. Include a supervisor
that restarts the wrong generation or terminates both workers.
Include two concurrent reservations against the same resource and a
worker whose lease expires while it still consumes capacity. Check that
recovery capacity stays available and that release is observed before
reuse. After repeated cycles, compare retained resources with the expected
steady state of the new build, allowing only declared retention. Report
all verified resource tradeoffs for each mode under the floor rules above.

Predeclare allowable interruption, drain limit, exposure, completion,
resource and recovery thresholds. A forbidden disconnect, unauthorized
overlap, missing required effect, unauthorized duplicate or unsafe restart fails
that claim regardless of averages. Unresolved ownership must block further
effects. Verify safe refusal separately from continuity. Missing client or
destination evidence leaves the success claim unproven. Keep these results
within the existing evidence tiers and release process.
