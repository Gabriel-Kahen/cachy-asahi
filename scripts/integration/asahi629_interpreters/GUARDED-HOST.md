# Guarded host ownership for the Asahi629 interpreter trial

The host packet derives from the immutable signed interpreter stage and
the reviewed attempt-08 ownership and cache guard. It retains the stock
offline R132 kernel and 48-argument QEMU vector with 4 vCPUs and 4 GiB of
guest RAM. The only copy adaptation is from the inherited exact two
sparse copy calls to mandatory reflinks. The input roles use the reviewed
cold control, cold boot, seed and transaction kernel paths. Their full
original pins are checked in the actor. Each replay or live case has
its own exact scope, container name, and fresh output.

The actor remains capped at 4 CPUs, 6 GiB memory, zero swap and 256
PIDs. The owner's entry gate requires eight qualifying one-second
intervals and 23 GiB of free disk. Denial peaks are capped at 5 GiB.
The live owner preserves the same immediate and sustained pressure
limits, zero swap and critical memory-event refusal, and independent
scope and container retirement. The outer deadlines are 420 seconds
for each denial and 1,500 seconds for live. The inherited worker limits
remain 1,200 seconds for prepack and 3,600 for the guest. The outer
deadline takes precedence.

## Verify unissued materials

```sh
host=scripts/integration/asahi629_interpreters/guard_host.py
python3 -I -B -Werror "$host" verify --bundle "$bundle" --bundle-sha256 "$bundle_sha"
python3 -I -B -Werror "$host" trust --bundle "$bundle" --bundle-sha256 "$bundle_sha"
```

These operations re-derive case vectors without running an owner or
changing cache residency. Trust verifies the same Preview and
interpreter signatures in separate public-only homes. Both TEST
certificates must cover the full 5,820-second admission allowance.
The actor rechecks both for more than 3,600 seconds immediately before
the exact QEMU call. A changed signer, stage, boot profile or immutable
operand requires a new reviewed host packet and denial pair.

## Scheduled sequence

Use the exact generated vectors. The coordinator supplies a separate
canonical `ROOT_ASAHI629_INTERPRETERS_SLOT_V1` grant for each of cold,
warm and live. A grant binds the nonce, case, actor preparation pin,
QEMU argv digest, grant start and expiration, prior denial pins,
quiet observation and live readiness. It must cover the whole
scheduled case window. The grant's issuer is Root. The grant template
deliberately has no issuer or validity times. The owner records an
exclusive one-use slot claim before it opens the scope. A failed or
consumed scope needs a separately selected attempt.

1. After a coordinator grant for cold, run the cold vector. The actor
   evicts only the two exact backing inputs and verifies measured
   cold residency. It reaches and records the QEMU call, rehashes the
   inputs, checks that the result volume is empty and retires. The
   subprocess fence prevents QEMU execution.
2. Select the cold terminal digest independently. Issue warm with
   that exact prior pin and run its vector. Warm measures backed-data
   residency using the same reviewed cache control. Select its
   independent terminal digest on success.
3. After both denials and while the coordinator still holds the slot,
   take the fresh 20-second quiet observation and derive readiness.
   The live command requires that receipt to be no older than 240
   seconds. The readiness document also pins the original base
   binding with issuer Root and the scoped selection naming that
   exact base and stage. The coordinator writes those two reviewed
   bodies separately, then issues the live slot grant referring to
   the readiness and quiet hashes and both denial terminal pins.
4. Run live with its separately selected grant. The captured QEMU
   vector must equal the two denial vectors. Hold the slot through
   independent stopped binding. That operation joins the exact
   host QEMU PID/start ticks, cgroup, scope and container, checks
   the raw QEMU and actor receipts, and observes scope, container
   and QEMU absence twice more. Then run the readback vector against
   the stopped result and root before retiring the private root.

A planning allowance is 30–60 seconds per denial prepack, about 8–11
minutes for live QEMU including both interpreter lifecycles, and
45–90 seconds for stopped readback, plus quiet admission. These are
estimates from comparable retained Asahi629 runs. Allow about 15
minutes for live and readback, or 18 minutes with both denials. The
interpreter lane has yet to measure its live runtime.
