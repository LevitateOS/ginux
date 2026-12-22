# Root idea audit

Judges whether the central ideas are good, not whether the parts are well built. Findings only:
nothing here is a decision or a task until the owner says so.

## Whole project: every system call stops in a userspace supervisor

- **Verdict:** Bad idea
- **In one sentence:** Ginux stops every call to decide it, then lets the host kernel run most allowed calls anyway, so it pays for a second kernel without getting the isolation of one; the host kernel can enforce most of the same contract itself.
- **Decision:** Open
- **Audited:** 2026-12-22, at `223de663` (this fork's `main`; upstream was 40 commits ahead, and only its log, file list and parts of two documents were read)
- **Covers:** the native backend (`ptrace-native`), which runs real workloads. Not judged: the instance recipe format, the command line, the image tools, and the development method (gates).
- **Read:** README, architecture, plan, security, performance and allocator documents, parts of the gate records, and selected parts of the supervisor, contract and host helper. The code was sampled, not read in full. The Ginux tests were not run. A timing probe and, in a follow-up the same day, a comparison of one recipe under Ginux and under kernel features were run outside the repository (`docs/kernel-enforcement-map.md`).

### The real problem
People who run software they don't fully trust, such as an AI agent or a build script, need to state in one reviewable place what it may see and do, and have that hold.

### The root idea
To limit what a workload can do, the system stops every system call and has a userspace supervisor decide, rewrite or answer it before the host kernel may act.

### Trace
1. Path snapshots, `clone3` snapshots and address copies → another thread could change an argument after the supervisor checked it. *Consequence*, because the check and the action happen in two different places (`crates/ginux-init/src/native_path.rs:3`).
2. The namespace commit barrier → a rename could land between the check and the kernel's own path lookup. *Consequence* of the same split (`docs/filesystem-mediation.md:19`).
3. Virtual process numbers, signal senders, timers, robust-lock lists, wait results → programs run as host tasks but must see other identities. *Consequence*, because the kernel's own process and user namespaces are not used for this.
4. The selective mode, the yield broker and the performance gates → a stop per call is slow. *Consequence*.
5. All of these → every call is stopped and decided in userspace. *Choice*: the kernel can also refuse or confine an operation at the moment it performs it.
6. That choice → the contract must hold before any host effect. *Need*, stated as the first security invariant (`hdae/ARCHITECTURE.md:42`). That Ginux itself makes each decision (`README.md:34`) is the owner's recorded decision about how, not part of the need.

Kinds considered:
- **Wrong mechanism:** fits. The kernel does the work, and a second program guesses beforehand what it will do.
- **Built instead of bought:** fits in part. gVisor is named as the closest relative, and the allocator was built although alternatives existed.
- **Split or copied:** fits. There are two separate supervisors, `native` and `launch`.
- **Too general:** nearly fits. The catalog has about 200 calls, but each was added for a named workload.
- **Serves no purpose here:** fits the allocator only.
- **Wrong problem, too early, wrong person or place:** no evidence.

Rejected as the root:
- **Writing an own kernel layer instead of using gVisor** (built instead of bought) is the strongest of a different kind. It sits below this choice: if the kernel enforces most of the contract, there is little left to buy or build.
- **ptrace as the way to stop calls.** Seccomp notification was measured for one call and stayed at about 0.03x native speed (`hdae/STATUS.md:120`). Another way to stop every call keeps the problem.

### Machines
| Machine | What it is for | Fact that supports it (source) | Needed? |
|---|---|---|---|
| Instance recipe and contract | One reviewable statement of authority | The project's stated question (`docs/how-ginux-differs.md:16`) | Yes |
| Image import, overlay root, inject and extract | A root to run in | Already built on kernel overlay mounts (`scripts/ginux-host-instance-helper.sh:937`) | Yes |
| Stop on every call (about 200 catalogued, 1 runs directly) | Decide before effect | Contract must hold first; nothing requires a stop for each call (`crates/ginux-contract/src/lib.rs:643`) | Smaller |
| Path, clone and address snapshots; commit barrier | Keep check and use the same | Only the supervisor's split creates the gap | No, once the kernel decides |
| Virtual process, signal, timer and lock bookkeeping | Hide host identities | Process and user namespaces do most of this | Smaller |
| Synthetic `/proc`, `/sys`, cgroup view | Hide the host, let systemd start | systemd is a named baseline | Smaller, probably |
| `launch` lane, about 15,000 lines in `ginux-init` | A second supervisor with its own storage and descriptors | Listed as a maintainer diagnostic (`docs/cli-command-model.md:120`); the downstream recipe tool now calls `start` | Probably not |
| Guarded allocator | Harden workload memory | Opt-in; 0.57x to 0.68x of the distribution allocator's speed (`docs/allocator-performance.md:9`) | No: the contract doesn't depend on it |
| Instruction interpreter ("security" profile) | Keep execution out of the host kernel | Kept as evidence, not the path for real programs (`hdae/ARCHITECTURE.md:115`) | Probably not |

The allocator costs a library in the package and an open gate; it would be needed if memory-safety hardening became a goal of its own.

### Why it holds up, or doesn't
- **Best case:** a supervisor can return invented answers, record every decision, and apply rules the kernel has no words for. If it answered calls itself, as gVisor largely does, it would also keep hostile code away from much of the host kernel.
- **Confirmed:**
  - The filter's default action is "stop for the supervisor" (`crates/ginux-init/src/supervisor.rs:186`). The default mode, called selective, exempts one call, `sched_yield`.
  - The general path for an allowed call resumes it, and the host kernel executes it inside the traced program (`crates/ginux-init/src/main.rs:14321`). The documents say the host kernel stays trusted (`README.md:388`). So the shielding in the best case is mostly absent; what is refused could also be refused by a plain seccomp filter.
  - The confinement underneath is `chroot`, an unprivileged user and `NoNewPrivs` (`crates/ginux-init/src/main.rs:3480`). No Landlock rule, mount namespace or process namespace is set up for a workload.
  - The main supervisor function is about 7,800 lines (`crates/ginux-init/src/main.rs:6588` to 14355).
  - Of 57 non-merge commits since 1 December, 39 have titles that mark them as supervisor work. Many repair supervision itself: tasks killed while stopped, replaced results, locks of dead owners.
  - The project's own measurement gave about 46 µs for a supervised yield against 1.55 µs natively, under emulation (`hdae/gates-deferred/11-performance-characterization.md:294`). The passing processor and memory rows make few calls (`docs/launch-performance.md:3`).
  - The probe for this audit, on a busy machine, so only the ratios matter: `stat` took about 2.0 µs natively, 1.8 to 2.2 µs under Landlock plus seccomp, 2.0 to 2.7 µs with namespaces added, and 17 to 20 µs under a bare tracer that decides nothing.
- **Inferred:**
  - Recipes other than `rocky10-agent-workspace` map to kernel features as well. That one was mapped and mostly tried: every rule has a kernel feature, and no call had to be stopped (`docs/kernel-enforcement-map.md`).
  - Known gaps: Landlock limits TCP by port, not by address, and not UDP, so network rules also need a network namespace with a packet filter. A log of every call, exact custom errors and changing individual results still need a stop. Host processor and memory details stay visible.

### Alternatives
| Option | Cost | Gives up |
|---|---|---|
| Do nothing | Continued repair of supervision; roughly tenfold cost per call | Nothing now |
| Make stops cheaper (fewer stops per path call, more direct calls) | Moderate, known work | Keeps the check/use split and its bookkeeping |
| **Let the kernel enforce, and stop only calls whose answer the contract changes** | A new backend: mounts, namespaces, Landlock, cgroups, packet filter, seccomp | Full call log by default; support for older kernels; adds user-namespace attack surface when run without root |
| Use gVisor under the same recipe | An adapter, and a large outside dependency | Control over semantics; its own call overhead |
| Answer all calls in Ginux, never the host | Very large: files, memory, network | Years of work, and compatibility |
| Small virtual machine per instance | Guest kernel, image and device setup | Light start; needs virtualization on the host |
| Shrink the requirement: only build jobs and agents, no systemd inside | Little | The accepted Rocky systemd baseline |

Pick: let the kernel enforce, because it checks at the moment of the action, so the check/use gap doesn't exist, and ordinary calls stay close to native speed. Ginux keeps its purpose: one contract, deliberately smaller than Linux, with its own answers where the contract asks for them.

This is the owner's design to change. The gate record names "a host-kernel enforcement architecture" as something only the human can authorize (`hdae/gates-deferred/11-performance-characterization.md:491`), and a kernel module was tried and abandoned (`hdae/PLAN.md:271`). This option needs no module, only features Linux already ships.

### What disappears, and what stays
- **Disappears:** argument snapshots and replay, the commit barrier, most descriptor and socket shadow tables, most identity translation, the yield broker, and the performance work on stops.
- **Stays:** the recipe and its precedence rules, the contract compiler, image handling, instance lifecycle, the command line, the adversarial tests, and a small supervisor for calls whose answer really differs.
- **Can go regardless:** the allocator, and probably the `launch` lane and the interpreter.

### Next step
- **Done:** `config/examples/rocky10-agent-workspace.toml` was mapped field by field and tried with a small program; its systemd was booted separately (`docs/kernel-enforcement-map.md`). The result supports the verdict.
- **Do first:** boot that recipe's systemd under exactly those rules, with a real network route, and point the existing filesystem and network escape tests at it. Delete nothing.
- **Right either way:** apply or reject the `read` lists by path; take in upstream's support for running without host privilege, which already uses a user namespace; keep the escape tests independent of the backend; confirm whether anything still uses `launch`.
- **This audit is wrong if:** that recipe still needs frequent calls such as `open`, `stat` or `read` to be stopped; or an existing escape test passes under Ginux today and fails under the kernel rules with no fix short of a stop; or a log of every call turns out to be a firm requirement.

### Harm happening now
- **Accepted contract rules that were not applied (confirmed by running it; fixed since).** With the native backend, a program could create files in `/home` although only four other folders were granted, start 40 processes against a limit of 16, and use 256 MiB against a limit of 64. The path lists for writing only switched writing on as a whole. These rules are applied now; the `read` lists still only switch reading on (`crates/ginux-instance/src/lib.rs:645`). Upstream's code has the old behaviour.

Otherwise not looked for beyond the project's own documents. Two limits they already state:
- A descriptor received in a message from outside the instance can be missed by the check (`docs/security-boundary.md:93`).
- Upstream's current text says unprivileged code inside an instance can still end that instance.

### What changed since the last audit
Same day, after the first version: the recipe was mapped and tried, which confirmed the pick for that recipe and found the unenforced rules. The verdict is unchanged. The unenforced write, process and memory rules were then fixed in the native backend.
