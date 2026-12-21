# tc8-harness
W3C SCXML-based conformance test harness for automotive Ethernet ECUs (OA TC8 Layer 3-7)

[![build-test](https://github.com/newmassrael/tc8-harness/actions/workflows/build-test.yml/badge.svg)](https://github.com/newmassrael/tc8-harness/actions/workflows/build-test.yml) [![smoke-test](https://github.com/newmassrael/tc8-harness/actions/workflows/smoke-test.yml/badge.svg)](https://github.com/newmassrael/tc8-harness/actions/workflows/smoke-test.yml) [![site](https://github.com/newmassrael/tc8-harness/actions/workflows/site.yml/badge.svg)](https://github.com/newmassrael/tc8-harness/actions/workflows/site.yml)

**Languages**: [English](README.md) · [한국어](README.ko.md)

**Case browser**: <https://newmassrael.github.io/tc8-harness/> — per-case page for all 543 active cases (description + test approach + verdicts + packet timeline + raw SCXML + source links), in English and Korean.

## Scope

`tc8-harness` verifies that a vsomeip-based DUT (ECU) conforms to OA
TC8 v3.0 Layer 3-7 — IPv4, ARP, ICMPv4, UDP, DHCPv4 client, link-local
autoconf, TCP, SOME/IP, SOME/IP-SD. The current corpus is **543 / 543
active cases** at 100 % spec coverage.

**Non-goals** (out of scope by design):

- Submission for OA's official TC8 certification (Vector CANoe / TTCN-3
  only — this is a pre-qualification + CI-regression tool, not a
  certification package).
- Layers 1-2 (PHY, IEEE 802.1 Qav/Qbv TSN).
- EMC / environmental testing.
- Specs other than OA TC8 v3.0, OEM-custom assertions.

## Architecture

```mermaid
flowchart LR
  subgraph Tester["tester host (Linux)"]
    direction TB
    cap["capture<br/>libpcap (in-kernel BPF)"]
    dis["dissect<br/>own RFC decoders + direct SOME/IP parser<br/>(libtins: TCP reassembly only)"]
    traits["per-case TestCaseTraits&lt;SM&gt;<br/>stimulus(Captured&, cfg, iface)<br/>verdictFor(State) → pass/fail/…"]
    sce["W3C SCXML interpreter (embedded SCE)<br/>cpp:-prefix conds + donedata<br/>&lt;sce:use template&gt; reuse"]
    ut["upper-tester<br/>binary opcodes over UDP:30600"]
    cap --> dis --> traits --> sce --> ut
  end
  subgraph DUT["DUT (tc8-dut firmware)"]
    fw["vsomeip ECU fw"]
  end
  cap <-->|ethernet| fw
  ut -->|UT RPC| fw
```

Each TC8 case lives at `tests/<case_id>/<case_id>.scxml` plus a
matching `src/sce_integration/include/sce_integration/cases/<case_id>.h` that specialises
`TestCaseTraits<SM>`. Adding a case = those two files. CMake auto-wires
the rest (codegen, registration, BPF group, build dependency on
`tests/_templates/*.sce-template.xml` fragments via SCE's
`--write-deps`).

### Key technology choices

| Layer | Choice | Why |
|-------|--------|-----|
| Capture | **libpcap** (libtins thin wrapper) | mature, portable, in-kernel BPF; hardware timestamps not needed at L3-7. |
| SOME/IP dissect | **direct C++ parser** | Wireshark dissector is GPL → incompatible with our Apache-2.0 + SCE AGPL-with-linking-exception stack. Header is small (50-100 LoC). |
| SOME/IP payload | **CommonAPI generated InputStream** | reuses TLV/endian/alignment baked into `.fidl`/`.fdepl`-driven proxy code. |
| Stimulus | **vsomeip C++ API directly** | mesh abstraction adds friction in test context; vsomeip is the canonical client. |
| Orchestration | **W3C SCXML via SCE static AOT** | per-case state machine in standard format, AOT-compiled to C++; mesh-independent. |
| Test event injection | `engine.raiseExternalEvent(...)` | standard SCE entry point. |
| Verdict reporting | `<final>` state + `<donedata>` JSON | W3C-standard, language-agnostic; collected via SCE's `DoneData::getContent()`. |

### Test case shape

Happy path:

```xml
<scxml xmlns="http://www.w3.org/2005/07/scxml"
       xmlns:cpp="urn:sce:cpp" version="1.0" initial="setup">

  <state id="setup">
    <onentry><send event="stimulus.fire"/></onentry>
    <transition event="stimulus.fire" target="waiting"/>
  </state>

  <state id="waiting">
    <onentry><send event="deadline_exceeded" delay="50ms"/></onentry>
    <transition event="captured.response" cond="cpp:ev.field_x == 42" target="pass"/>
    <transition event="deadline_exceeded" target="fail_timeout"/>
    <transition event="captured.response" target="fail_field"/>
  </state>

  <final id="pass"><donedata><content>{"verdict":"pass"}</content></donedata></final>
  <final id="fail_timeout"><donedata><content>{"verdict":"fail","reason":"no_response_within_50ms"}</content></donedata></final>
  <final id="fail_field"><donedata><content>{"verdict":"fail","reason":"field_x_mismatch"}</content></donedata></final>
</scxml>
```

Timing assertions piggyback on transition races between the observed
event and a `<send delay="…ms"/>`-driven deadline event — W3C-standard,
no script-engine clock dependency.

## Development Setup

### The build environment

Every lane builds in one environment, declared by `flake.nix`: the compilers, CMake,
Python, libpcap and libtins, the Rust toolchain, the SOME/IP stack of
`third_party/someip-stack.json` with both CommonAPI code generators, and `sce-codegen` at
the pinned revision. Its image is published to the GitHub Container Registry, with the
source of everything in it, and `nix/image.lock` names it by digest. `scripts/tc8-env`
runs a command in that image, so a machine needs only Docker:

```sh
scripts/tc8-env run -- cmake -S . -B build-env -DCMAKE_BUILD_TYPE=Release
scripts/tc8-env run -- cmake --build build-env -j8
scripts/tc8-env run -- ctest --test-dir build-env --output-on-failure
```

The repository is mounted at its own path, and a build tree made in the image is used
from the image: its programs find their libraries there. With Nix installed, `nix
develop` opens a shell with the same tools.

A change to anything the image is built from (`flake.nix` and `nix/`, the stack's
declaration, vsomeip and its patches, the SCE pin) gives the image a new recipe. The
`env-image` workflow publishes it once the change is on `main`; `scripts/tc8-env image
pin` then writes its digest into `nix/image.lock`, and build-test's lock check fails until
that is committed. To try such a change first, build the image here and run in it:

```sh
TC8_ENV_IMAGE="$(scripts/tc8-env load)" scripts/tc8-env run -- <command>
```

The wire lanes run in the image too, as a privileged container, which builds its
namespaces, veth pairs and tap devices inside the container's own network namespace:

```sh
scripts/tc8-env --privileged run -- dut/env/orchestrator/run-isolated.sh \
    dut/env/orchestrator/target/debug/tc8-orchestrator --workers 4 ICMPv4_TYPE_08
```

A build on the host uses the tools below. The bx commands that build the tester alone
(`build`, `verify`, `harness-remote`) build on the host, because the tester they make
runs on the host's own interfaces, and a binary built in the image finds its libraries
only there.

### Prerequisites

- C++17 toolchain (g++ 9+ or clang 12+)
- cmake 3.16+
- libpcap-dev, libtins-dev
- quilt (`sudo apt install quilt`) — drives the vsomeip patch series
- python3 (spec inventory tooling)
- for the ETS mock DUT (`TC8_BUILD_MOCK_DUT`, on by default): CMake 3.19+, git,
  curl, unzip, flock and a Java runtime (8 or newer, for the CommonAPI code
  generators). Everything else it links comes from
  [the SOME/IP stack](#the-someip-stack) script; nothing has to be installed by hand.

### Bootstrap (fresh clone)

```sh
git clone --recursive <repo-url> tc8-harness
cd tc8-harness
git config core.hooksPath .githooks    # enable in-tree commit-msg validator (COMMIT_FORMAT.md)
cmake -B build -DTC8_SCE_FIND_PACKAGE=OFF \
      -DCMAKE_PREFIX_PATH="$(scripts/setup-someip-stack.sh)"
cmake --build build -j4
```

If the clone is non-recursive, populate the submodule first:

```sh
git submodule update --init --recursive
```

A tester-only build (`-DTC8_BUILD_MOCK_DUT=OFF`) needs no SOME/IP stack at all.

### The SOME/IP stack

The ETS mock DUT links Boost, the patched vsomeip and the two CommonAPI runtimes, and
runs the two CommonAPI code generators. Which version of each is declared once, in
`third_party/someip-stack.json`, by an identity that cannot move: a sha256 for a
downloaded archive, a commit for a git source. vsomeip is the `third_party/vsomeip`
submodule plus `patches/vsomeip/`.

`scripts/setup-someip-stack.sh` is the one recipe that builds that declaration, and
every path uses it: a developer, the hosted and self-hosted CI jobs, and a bx build
(`bx --command dut`). It needs no root. It builds into a prefix under
`~/.cache/tc8-harness/someip-stack/` named after everything the build reads (the
declaration, the recipe, the vsomeip commit and patch series, the compilers and the
machine), prints that prefix, and reuses it the next time the inputs are the same. A
finished prefix is read-only; one unused for 30 days is removed by a later run. Pass the
prefix to CMake:

```sh
cmake -S . -B build -DCMAKE_PREFIX_PATH="$(scripts/setup-someip-stack.sh)"
```

The configure refuses a stack that is not the declared one (`cmake/tc8_someip_stack.cmake`):
a CommonAPI, CommonAPI-SomeIP, Boost or generator of another version fails it, naming
what it found and where. vsomeip is checked by its source instead of a version number,
because `TC8_VSOMEIP_SRC` may point at a consumer's own tree.

To change a component, edit the declaration (version, URL, and the sha256 or commit of
that exact source). Every lane picks the change up from there; no workflow lists versions.

`scripts/setup-someip-stack.sh --prefix DIR` builds into a directory of your choosing
instead (a container image, a host-wide install), with no key and no reuse.

`setup-vsomeip.sh` is the vsomeip step of the stack script, and can be
run alone. It takes the install prefix as `argv[1]` (or
`VSOMEIP_INSTALL_PREFIX`; default `/usr/local`), and asks for sudo
only when it cannot write that prefix. It always resets the submodule to the pinned sources
before re-applying the patch stack — restoring modified tracked files AND
dropping files a previous apply created (keeping `build/` for incremental
rebuilds) — so re-runs are idempotent from any prior state, including
extra layers whose patches create files. It configures the build with
`-DCMAKE_INSTALL_RPATH='$ORIGIN'` so the installed libvsomeip3 resolves
its dlopen'ed plugins (cfg/sd/e2e) and co-installed deps from its own
directory — a prefix outside the ld.so search path needs no ldconfig or
`LD_LIBRARY_PATH`.

### OEM extension layers (patches + configure flags)

An OEM consuming this harness stacks private vsomeip changes WITHOUT
editing the base series, through three environment seams:

- `TC8_EXTRA_VSOMEIP_PATCHES` — `:`-separated list of quilt patch dirs
  (each with its own `series`), applied on top of `patches/vsomeip/` as
  one merged stack. Generate OEM patches against the base-patched tree
  (apply the base series first, then `quilt new/add/refresh`), and
  refresh them whenever the submodule pin moves.
- `TC8_EXTRA_VSOMEIP_CMAKE_ARGS` — whitespace-separated extra configure
  args (e.g. the feature toggle an OEM patch layer introduces). Appended
  after the defaults, so a duplicated `-D` overrides them.
- `TC8_VSOMEIP_SRC` — the vsomeip **source tree** to patch and build,
  replacing the vendored submodule (see below).

```sh
TC8_EXTRA_VSOMEIP_PATCHES=/path/to/oem/patches \
TC8_EXTRA_VSOMEIP_CMAKE_ARGS="-DENABLE_MY_FEATURE=ON" \
scripts/setup-someip-stack.sh
```

All unset => the public build, byte-identical. All three are part of the
stack's key, so a changed OEM layer or flag builds a new prefix rather than
reusing one built without it. An OEM caching the prefix elsewhere keys that
cache on `scripts/setup-someip-stack.sh key` for the same reason.

#### Pinning the vsomeip source independently (`TC8_VSOMEIP_SRC`)

The two patch/flag seams stack layers *on* a source tree; neither selects
it. Without a third seam the vsomeip commit a consumer's DUT is built
from is whatever the harness pin happens to carry, so a harness bump
taken for a harness reason moves the consumer's SOME/IP base too —
`9e5d3c54` moved the vendored pin across a minor release (3.7.1 → 3.7.3).
For a consumer whose DUT is part of what it certifies, that base is
evidence: it has to be held while unrelated harness pins move, and
advanced when the consumer chooses.

`TC8_VSOMEIP_SRC` names the tree to patch and build:

```sh
TC8_VSOMEIP_SRC=/path/to/oem/third_party/vsomeip \
TC8_EXTRA_VSOMEIP_PATCHES=/path/to/oem/patches \
scripts/setup-someip-stack.sh
```

Rules that come with it:

- It must be a **git checkout of vsomeip**. The script resets the tree to
  pristine sources (`git checkout -- .` + `git clean -fdx -e build`)
  before applying the series, so it needs git, and it refuses a tree that
  does not look like vsomeip rather than running a destructive clean in
  the wrong directory. A relative path is resolved before use.
- **The base series still applies**, to whatever tree is named. A
  different COVESA commit may fuzz or fail there; quilt refuses loudly and
  the consumer owns that consequence — the harness does not adapt its
  series to a tree it does not pin.
- **The install prefix is what the tester compiles against**
  (`find_package(vsomeip3 REQUIRED)`), not the source tree, so the harness
  build itself is unaffected.
- **Cache keys**: CI folds `git rev-parse HEAD:third_party/vsomeip` into
  the SOME/IP stack cache key. With the override set that SHA no longer
  describes what was built, so a consumer caching the install must fold in
  its own source pin — the same caveat as for the OEM patch dir and flags.

Unset => the vendored submodule, so public CI and any public build are
unchanged.

#### Declining a base-patch behaviour

Both seams above are *additive*: they stack layers on the base series,
they cannot remove one. A base patch that relaxes a stock vsomeip
behaviour can therefore collide with a consumer whose own specification
mandates exactly the behaviour it relaxed — and reverting it from the OEM
layer would couple that layer's patch text to the base patch's inserted
lines, so every upstream touch of the same function breaks it.

Such patches are instead **compile-gated behind an `ENABLE_TC8_*` CMake
option, defaulting to ON**, so declining the behaviour is one flag through
the existing `TC8_EXTRA_VSOMEIP_CMAKE_ARGS` seam and needs no patch at
all. The option name is the stable contract: it survives renumbering or
renaming of the patch that introduces it.

| Option | Patch | ON (default) | OFF | Cases asserting ON |
|--------|-------|--------------|-----|--------------------|
| `ENABLE_TC8_ANSWER_MULTICAST_FIND` | `0002-answer-multicast-findservice` | a FindService whose SD Unicast Flag is 0 is answered with a multicast OfferService | stock `SIP_SD_91` — such a Find is ignored | `SOMEIPSRV_SD_BEHAVIOR_04`, `SOMEIP_ETS_130` |

```sh
TC8_EXTRA_VSOMEIP_CMAKE_ARGS="-DENABLE_TC8_ANSWER_MULTICAST_FIND=OFF" \
scripts/setup-someip-stack.sh
```

That row's two sides are not equally backed, which is worth knowing before
picking a side. `PRS_SOMEIPSD_00843` (AUTOSAR FO R22-11) requires the drop
with a SHALL — "Entries received with the unicast flag set to 0, shall not
be answered with unicast but ignored" — and `PRS_SOMEIPSD_00423` scopes its
answer behaviours to Unicast Flag = 1; only the basic-implementation rule
`PRS_SOMEIPSD_00422` is flag-agnostic, and it names unicast. TC8's own
Reference row for `SOMEIPSRV_SD_BEHAVIOR_04` marks its source **(SHOULD)**.
The default is ON because this harness certifies against TC8, not because
the answer is the better-supported reading.

Turning a gate off makes the cases in the last column stop asserting
their property against that DUT — record them in the consumer's own
`--inventory-overrides` JSON rather than reading the result as a harness
regression.

`0001-relax-return-code-on-requests` carries no gate: no consumer
specification is known that mandates the stock return-code whitelist for
Requests. Gate it the same way, and add a row here, if one turns up.

### Adding a vsomeip patch

The harness vendors vsomeip via `third_party/vsomeip/` (submodule pinned to
3.7.3) and overlays a quilt series at `patches/vsomeip/series`. To add a
patch:

```sh
cd third_party/vsomeip
export QUILT_PATCHES="$(realpath ../../patches/vsomeip)"
quilt new 0002-<short-name>.patch
quilt add <files-to-edit>
# … edit files …
quilt refresh
quilt header -e 0002-<short-name>.patch    # add Subject + body explaining why
cd ../..
scripts/setup-someip-stack.sh               # the series is part of the stack's key: a new prefix
```

`patches/vsomeip/0001-relax-return-code-on-requests.patch` is the
reference for patch shape, ABI-preservation rules, and upstream-bug
narration. Keep patches surgical: gate by `MT_REQUEST` rather than
broaden whitelists, leave `MT_RESPONSE` validation intact, attach a
`Refs:` line to a tracking issue.

If the patch relaxes a stock behaviour that a consumer's own
specification could mandate the other way, compile-gate it as described
in [Declining a base-patch behaviour](#declining-a-base-patch-behaviour)
— `0002-answer-multicast-findservice.patch` is the reference for that
shape (`#ifdef` around the new branch, stock code preserved in the
`#else`, `option(... ON)` next to vsomeip's own toggles).

## Topology profiles

The **orchestrator** separates *what to test* (case list) from *where the DUT
lives* through topology profiles, selected with `--topology NAME` (default
`single-pc`); the `external` and `ssh-remote` profiles additionally take a
`--topology-conf FILE` (a TOML site descriptor under
`dut/env/orchestrator/examples/`):

| Profile | Tester | DUT | Workers | DUT spawn | DUT kernel conditioning | `--negative` |
|---------|--------|-----|---------|-----------|------------------------|--------------|
| `single-pc` | netns on this host | reference `tc8-dut` in that netns, or whatever [`[dut]`](#choosing-how-single-pc-launches-its-dut) names | unlimited | per case | yes | reference DUT only |
| `external` | this host's NIC | persistent external device (target ECU, second PC) | 1 | no — assumed running | no (logged) | no (rejected) |
| `ssh-remote` | this host's NIC | reference `tc8-dut` spawned per case on a second Linux PC over SSH | 1 | per case via SSH | no (logged) | no (rejected) |

This covers the deployment matrix: one PC (`single-pc`), PC↔PC
(`ssh-remote`, or `external` when the second PC runs its own DUT
image), PC↔target ECU (`external`), and target↔target (run the
orchestrator with `--topology external|ssh-remote` *on* an embedded-Linux
tester — only cross-building the binaries is left to the integrator;
the orchestration is identical).

Site parameters travel in a `--topology-conf FILE` (a TOML descriptor)
rather than the environment because `sudo`'s `env_reset` strips
environment variables under NOPASSWD rules:

```toml
# external-dut.toml
iface = "eth1"
dut_ip = "192.168.10.2"
tester_ip = "192.168.10.1"
```

```sh
sudo dut/env/orchestrator/target/debug/tc8-orchestrator --topology external \
     --topology-conf external-dut.toml ICMPv4_TYPE_08 ARP_07 ...
```

### Choosing how `single-pc` launches its DUT

A topology is a pairing of a **tester transport** (where the harness runs and what
wire it sees) with a **DUT lifecycle** (how a DUT gets onto that wire). `single-pc`
builds a per-worker netns pair and, by default, exec's the in-tree reference
`tc8-dut` into it. An optional `[dut]` section replaces only that second half — the
namespace, the vsomeip environment, the per-case log capture and the reap all stay
with the orchestrator:

```toml
# The DUT is a local executable, but not the in-tree one. The tester image can
# then ship with NO DUT in it and have one mounted in at run time — which is what
# keeps a confidential DUT stack out of the certification instrument's artifact.
[dut]
bin = "/mnt/dut/tc8-dut"
```

```toml
# The DUT is not an executable on this filesystem at all: a sibling container, a
# rig behind a script, a device that only has to be told to start.
[dut]
start = ["/opt/lab/launch-dut.sh", "--worker", "${WORKER}", "--netns", "${DUT_NETNS}"]
stop  = ["/opt/lab/stop-dut.sh", "--worker", "${WORKER}"]
```

`start` requires `stop`: the reap cannot fall back to the per-worker `argv[0]`
marker when the argv is the operator's, and a DUT that survives its case would
corrupt the next one. Both forms are run inside the prepared namespace, so per-case
DUT-side kernel conditioning keeps working. Available placeholders: `${WORKER}`,
`${DUT_NETNS}`, `${DUT_LOG}`, `${VSOMEIP_CONFIG}`, `${COMMONAPI_CONFIG}`,
`${VSOMEIP_BASE_PATH}`; the argv is executed directly, never through a shell.

Two consequences are enforced rather than documented-and-hoped: `--negative` is
**rejected** for any DUT that is not the in-tree reference (its curated rows assert
deliberately wrong expectations to prove the harness fails them — against a foreign
DUT a "pass" could just be a DUT that differs), and the `start`/`stop` form caps at
`max_workers` (default 1), since a site launcher usually fronts a single device.

### Giving the `ssh-remote` DUT the privileges its role needs

`suspendEthernetInterface` is an Upper Tester opcode: a conforming DUT is required
to be able to drop its own link, so `CAP_NET_ADMIN` is part of the DUT role rather
than a local packaging preference. On `single-pc` the DUT inherits root from the
orchestrator inside its netns and the question never comes up; over SSH it does,
and `remote_wrap` is the seam for it:

```toml
ssh_target = "developer@192.168.10.2"
remote_dut_bin = "/opt/tc8/tc8-dut"
# Prefix on the remote launch. sudo -n is the usual content; a lab fixture,
# taskset, or a container client also fit.
remote_wrap = "sudo -n"
```

The prefix is applied to the **reap** as well as the launch. That is not a
convenience: elevating only the launch fixes the DUT completely and leaves it
*unreapable* — the ssh user's `pkill` cannot signal a root process — and the
survivor then holds the SD and Upper Tester ports for every case after the first.
The rule is the same one the `[dut]` `start`/`stop` pair states, at the narrower
width this lifecycle needs: the binary is still ours so the *selector* stays
derivable (`pkill -x tc8-dut`); what the site supplies is the *authority*. Whether
the pair actually works is then measured in preflight rather than assumed — a
sudoers rule that permits the DUT binary but not `pkill` fails the run at
provisioning, with the reap command it tried printed out.

No-silent-failure guarantees, regardless of profile:

- **Preflight before any case**: profile contract validation (missing
  hook/variable enumerates every gap), interface existence + link
  state, DUT ICMP reachability, SSH/remote-binary checks
  (`ssh-remote`), and an Upper Tester probe (`tc8-harness ut-ping`,
  the side-effect-free UT `OpPing` 0x15 — the reply also reports the
  DUT firmware's highest implemented opcode). On `external` a missing
  UT is a WARNING by default (the `--topology-conf`'s `require_ut = true`
  makes it fatal); on `ssh-remote` the probe spawns one transient remote
  `tc8-dut` and a non-answer is a hard failure with the remote log
  dumped. That same transient DUT pays for two more checks, because
  every one of the four above can pass while the run is still
  meaningless:
  - **the tester listens for the DUT's SD** (`tc8-harness sd-probe`, a
    passive capture that holds the SD multicast membership). The Upper
    Tester is unicast, so it cannot exercise the multicast leg — and a
    DUT host missing a multicast route on its test NIC emits no SD at
    all while answering everything else, which reads as a silent DUT and
    is not one. Zero SD frames stops the run and names the route.
  - **the reap is proved to work**: if a `tc8-dut` survives the probe's
    own reap, the launch and the reap do not have the same privileges
    (see `remote_wrap` below). Caught here rather than on the *second*
    case, where the survivor would be holding the SD and Upper Tester
    ports.
- **Explicit SKIP**: a case the topology cannot execute (e.g.
  `DHCPv4_CLIENT_USAGE_01` without a secondary interface) is reported
  as SKIP with the reason in stdout, the summary, and JUnit
  (`<skipped/>`), never as a misleading timeout FAIL.
- **Conditioning transparency**: per-case Linux-reference DUT kernel
  conditioning (sysctl/neigh shaping) that a profile cannot apply is
  logged per case (`INFO ... DUT-stack conditioning not applied`), so a
  verdict difference against the single-pc baseline is explainable from
  the run output alone.
- **Execution ledger**: the summary cross-checks processed-case count
  against the scheduled total; a worker that dies mid-run (crash,
  stdin-slurping child process) turns the run into a hard FATAL instead
  of a clean "all cases passed".
- **Flag gates**: `--negative`, `--dut-first`, and `--workers` beyond
  the profile's capability are rejected at startup with the reason.
- **Multicast the capture can actually hear**: a passive pcap emits no
  IGMP report, so a bridge doing IGMP snooping (a wireless AP, or any
  managed switch with snooping on) prunes the DUT's SD traffic one hop
  short of the capture — and leaves no trace: the frames reach the
  interface, so they are dropped by no ring and truncated by no
  snaplen, and every completeness counter reads clean. The harness
  therefore holds memberships for the groups the case's own
  expectations name, before the `--ready-file` barrier releases the
  DUT, and records them in the trace (`capture[].multicast_groups`,
  `multicast_membership_held`). A group it could not join turns an
  absence-based pass into `inconclusive:capture_multicast_group_unheld_absence_unproven`
  rather than a pass the capture cannot support. A site whose wire
  forwards multicast unconditionally — and where the tester must emit
  no IGMP of its own — declines with `no_multicast_membership = true`
  in the `--topology-conf`; declining still records the groups as
  needed-and-unheld, so it cannot quietly restore the silent
  false-pass.

Self-contained verification fixtures for the non-default profiles live
in `dut/env/orchestrator/examples/` (`external-netns-fixture.toml`,
`ssh-remote-netns-fixture.toml`) — each declares a `[fixture]` selector
that emulates its deployment shape with an isolated netns (the
`ssh-remote` fixture includes a dedicated `sshd`) and can be run on any
single machine.

The `lwip-tap` profile (`--topology lwip-tap`) goes further: it drives a
real embedded TCP/IP stack (lwIP, `dut/lwip_dut/`) on a host tap,
including an Upper Tester on the lwIP socket API and a per-platform
known-fail ledger — see `dut/lwip_dut/README.md` for the verified
deviation list and the sweep recipe.

### Running the tester from a container

The DUT half of a two-machine run needs no toolchain — staged binaries and a
vsomeip runtime suffice. The tester half is ~18 shared libraries deep plus a
source-built SOME/IP stack, and every distribution spells those differently,
which is what makes "run the harness from the other machine" a chore. The image
in `docker/` removes the distribution from the equation:

```sh
docker build -f docker/Dockerfile -t tc8-tester .

docker run --rm --network host --cap-add=NET_RAW --cap-add=NET_ADMIN \
    -v "$PWD/site.toml:/site.toml:ro" \
    -v "$HOME/.ssh/id_ed25519:/root/.ssh/id_ed25519:ro" \
    -v "$HOME/.ssh/known_hosts:/root/.ssh/known_hosts:ro" \
    tc8-tester --topology ssh-remote --workers 1 \
    --topology-conf /site.toml SOMEIPSRV_FORMAT_01
```

It packages, it does not isolate: a conformance tester puts crafted frames on a
real wire, so it runs with host networking and raw-socket capability by
necessity. The site descriptor and the ssh key are MOUNTED, never baked — they
carry the operator's addresses, account names and interface names (an `enx…`
name encodes a MAC), none of which belong in a shared image any more than in
git. `.dockerignore` refuses `site.toml`, `*.local.toml` and key-shaped files
for the same reason.

The base is pinned to the distribution `build-test.yml` uses, so the image and
CI cannot drift onto different SOME/IP stacks.

### Cross-building for embedded testers (target↔target)

Running the tester on an embedded-Linux board reuses the topology
layer unchanged (`--topology external|ssh-remote` on the board); what
remains is cross-building the binaries. The repository ships a
toolchain file plus a portability-check mode that cross-compiles the
dependency-light core — the SCE engine and every wire builder /
SOME/IP dissector, where the endianness-sensitive code lives — with
nothing but a cross compiler installed:

```sh
sudo apt-get install g++-aarch64-linux-gnu
cmake -S . -B build-aarch64 \
      -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/aarch64-linux-gnu.cmake \
      -DTC8_PORTABILITY_CHECK=ON
cmake --build build-aarch64
```

The full `tc8-harness` / `tc8-dut` cross build additionally requires an
arm64 sysroot carrying libpcap, libtins, boost, vsomeip, and CommonAPI
(point `CMAKE_SYSROOT` at it and drop the portability flag) — sysroot
assembly is integrator-specific and intentionally out of scope here.

### Building only the vendor-neutral UTM SDK (no SOME/IP toolchain)

A consumer that only wants the exported `tc8-utm` SDK — the vendor-neutral
AUTOSAR Testability UTM (`ProtocolServer`, the `MiddlewareModule` /
`MiddlewareContext` seam, the POSIX `SocketBackend`, the tester-side client,
and the AUTOSAR engine libraries) — does not need the SOME/IP wire stack. Those
targets live behind three build-shape options, each defaulting `ON`:

- `TC8_BUILD_HARNESS` — the `tc8-harness` tester executable (the SOME/IP wire
  runner) and its per-case state machines; owns the vsomeip / CommonAPI link and
  the libpcap / libtins capture stack.
- `TC8_BUILD_MOCK_DUT` — the vsomeip / CommonAPI ETS mock DUT (`tc8-dut`).
- `TC8_BUILD_UNIT_TESTS` — the C++ unit tests.

The SOME/IP `find_package` set is gated on the first two, and the capture stack
on the harness or the unit tests, so an SDK-only configure needs neither:

```sh
cmake -S . -B build-sdk \
      -DTC8_UTM_INSTALL=ON \
      -DTC8_BUILD_HARNESS=OFF \
      -DTC8_BUILD_MOCK_DUT=OFF \
      -DTC8_BUILD_UNIT_TESTS=OFF
cmake --build build-sdk
cmake --install build-sdk --component utm-sdk --prefix <dir>   # find_package(tc8-utm)
```

With all three off, the build needs only a C++17 compiler and CMake — no
vsomeip3, CommonAPI, CommonAPI-SomeIP, libpcap, or libtins on the host. Every
default configuration keeps all three `ON`, so full builds are unchanged.

## Testing on a single computer (Linux netns)

The harness's primary development environment is a Linux network-namespace
sandbox on a single host. Two netns (`tc8-tester`, `tc8-dut`) are connected
by a veth pair, and the in-tree `tc8-dut` reference firmware runs in the
DUT namespace. No second machine, no physical ECU. This is the exact
topology CI uses on the self-hosted `[netns]` runner.

### Why netns?

A netns gives every TC8 case a private L2 broadcast domain with full
`CAP_NET_ADMIN`/`CAP_NET_RAW` — i.e. the harness can craft raw ARP /
IPv4 / TCP frames, observe wire-level retransmits, and toggle per-iface
sysctls without affecting the host. Veth pairs preserve real Ethernet
framing end-to-end (so libpcap captures and BPF filters behave the same
as on a real NIC), with the single caveat that veth defaults to
`CHECKSUM_PARTIAL` on transmit (`setup-netns.sh` disables that — see the
TX-offload section in that script for why).

### Topology

Both namespaces live inside the same Linux host (kernel + libpcap + libtins):

```mermaid
flowchart LR
  subgraph TesterNS["netns: tc8-tester"]
    harness["tc8-harness test<br/>--case &lt;ID&gt; -i veth-tester"]
    vt["veth-tester<br/>172.16.0.1/24<br/>(alias 172.16.0.4/24)"]
    harness --> vt
  end
  subgraph DutNS["netns: tc8-dut"]
    vd["veth-dut<br/>172.16.0.2/24<br/>(alias 172.16.0.5/24)"]
    dut["tc8-dut (vsomeip + UT)<br/>UT UDP:30600<br/>SOME/IP 30490..30510"]
    vd --> dut
  end
  vt <-->|veth pair| vd
```

Optional 2nd veth pair for `USAGE_01` (Topology 2, `SECOND_VETH=1`):
`172.17.0.1/24 (veth-tester2)` ⇄ `172.17.0.2/24 (veth-dut2)`.

### Quick smoke test (recommended first run)

After `cmake --build build -j4` finishes against the stack
`scripts/setup-someip-stack.sh` built:

The Rust **orchestrator** (`tc8-orchestrator`) is the sole driver — the bash
`smoke-test.sh` was retired once the orchestrator reached full parity. Build it
once, then run. `cmake --build` does not rebuild it, so after pulling or bumping a
pin, rebuild it too. A binary older than its sources refuses to start and prints
the commit it was built from, the commit its sources are at now, and the
`cargo build` command that rebuilds it.

```sh
( cd dut/env/orchestrator && cargo build )
ORCH=dut/env/orchestrator/target/debug/tc8-orchestrator

sudo "$ORCH"                                 # 1 worker, default case (SOMEIPSRV_FORMAT_01)
sudo "$ORCH" ARP_03 ARP_05                   # one or more specific cases
sudo "$ORCH" --workers 4 --negative          # negative-assertion suite

# Full positive suite: the harness enumerates the case set (the filters live on
# `--list-cases`, not the driver); the orchestrator runs the resulting list — the
# exact form CI uses:
sudo "$ORCH" --workers 4 $(build/tc8-harness test --list-cases \
    --exclude-deferred --exclude-platform-known-fail --exclude-serial \
  | awk '/^  [A-Z]/{print $1}')
```

The orchestrator does everything end-to-end:

1. provisions `--workers N` parallel netns pairs (`tc8-tester-$W` /
   `tc8-dut-$W`) with their own veth pair, vsomeip scratch dir, and
   symlinked binary paths under `/tmp/tc8-vsomeip.$$/$W/`;
2. launches one `tc8-dut` per worker in its DUT namespace with the
   correct `VSOMEIP_CONFIGURATION` / `VSOMEIP_BASE_PATH` / `COMMONAPI_CONFIG`
   environment;
3. launches `tc8-harness test --case <id> -i veth-tester-$W` in the
   matching tester namespace, with `--expect KEY=VALUE` tokens that
   describe the DUT's vsomeip identity (service/instance IDs, ports,
   MACs);
4. distributes the case list round-robin across workers;
5. enforces a per-case timeout, collects logs into the worker scratch
   dir (or `--log-dir DIR` if provided), prints a green/red summary,
   and exits non-zero on any failure.

Cap workers at the host's core count and remember the [project rule
against `-j8`+ build parallelism](#ci) also applies here: `--workers 4`
is the CI-validated upper bound.

### Manual workflow (step-by-step)

If you want to inspect what the orchestrator automates, drive the same
flow by hand:

```sh
# 1. Build (one-time per code change).
cmake --build build -j4

# 2. Provision the two netns + veth pair. Idempotent — tears down prior state.
sudo ./dut/env/setup-netns.sh                  # single pair
sudo SECOND_VETH=1 ./dut/env/setup-netns.sh    # add 2nd veth pair (USAGE_01)

# 3. Run tc8-dut inside the DUT namespace (foreground).
sudo ip netns exec tc8-dut env \
    COMMONAPI_CONFIG=$(pwd)/dut/dut_service/commonapi.ini \
    VSOMEIP_CONFIGURATION=$(pwd)/dut/dut_service/vsomeip.json \
    VSOMEIP_APPLICATION_NAME=tc8-dut \
    ./build/dut/dut_service/tc8-dut

# 4. From another shell, run a case inside the tester namespace.
sudo ip netns exec tc8-tester ./build/tc8-harness test \
    --case SOMEIPSRV_FORMAT_01 -i veth-tester -t 30 \
    --expect service_id=0xF4E7 --expect instance_id=0x0001 \
    --expect major_version=1   --expect ttl=3 \
    --expect minor_version=0   --expect eventgroup_id=0x0001 \
    --expect dut_iface_ip=172.16.0.2 \
    --expect udp_port=30502 --expect tcp_port=30501 \
    --expect sd_multicast_ip=224.244.224.245

# 5. Tear down when done.
sudo ./dut/env/cleanup.sh
```

The `--expect` set above mirrors the identity surface the orchestrator
derives from `dut/dut_service/vsomeip.json` + `ets.fidl` (see
`dut/env/orchestrator/src/dispatch.rs`). If you swap the DUT for a
different vsomeip configuration, update both sides together.

### Listing cases and case-name conventions

```sh
./build/tc8-harness test --list-cases                       # all registered cases, grouped
./build/tc8-harness test --list-cases --include-deprecated  # also show deprecated IDs
./build/tc8-harness test --list-cases --vs-spec             # coverage gap vs docs/spec/case_inventory.json
./build/tc8-harness test --list-cases --vs-spec --strict    # exit non-zero on any gap
./build/tc8-harness test --list-cases --exclude-deferred --exclude-platform-known-fail
                                                            # exclude IDs marked
                                                            # expected:false or
                                                            # platform_known_fail:true
                                                            # in docs/spec/inventory_overrides.json
```

Case IDs follow `<CATEGORY>_<NAME>_<NN>` (e.g. `ARP_03`, `SOMEIPSRV_FORMAT_14`,
`TCP_BASICS_11`). The full corpus is 543 active cases at 100% spec coverage.

### Negative-test mode (`--negative`)

`--negative` runs a curated set of cases with a deliberately-wrong
`--expect` token (e.g. `arp.dut_iface_ip` flipped to a non-DUT address)
and confirms the SCXML lands on the matching `fail:<reason>` final state.
This guards against the regression class "`expected.*` cond became
trivially-true so any DUT behaviour passes." A case must already be green
in positive mode before its negative row is added; the negative rows live
in `docs/spec/inventory_overrides.json` (each case's `neg_wrong_token` /
`neg_expect_fail` axis, which the orchestrator drives under `--negative`).

### Parallel workers and isolation

`--workers N` is the only knob you should ever need. Internally:

| Resource                | Scope                                | Why per-worker?                                                  |
|-------------------------|--------------------------------------|------------------------------------------------------------------|
| netns pair              | `tc8-tester-$W` / `tc8-dut-$W`       | independent L2 broadcast domains, ARP caches, sysctl state       |
| veth pair               | `veth-tester-$W` / `veth-dut-$W`     | one wire per worker, no cross-worker pcap leakage                |
| vsomeip scratch         | `/tmp/tc8-vsomeip.$$/$W/`            | UDS sockets + routing socket cannot share between workers        |
| symlinked binary        | `…/$W/{tc8-dut,tc8-harness}`         | `/proc/PID/cmdline`-scoped `pkill` for atomic per-worker cleanup |
| `$WORK_ROOT`            | `/tmp/tc8-workers.$$/$W/`            | per-case log files, captured DUT MAC, junit-record fragments     |

PID-scoping (`.$$` suffix) lets a CI runner and a local dev run share
the same host without colliding state. Stale-scope GC at startup
removes leftover dirs whose owner shell is gone.

### Capturing pcap for a case

Two ways:

- One case at a time: `tc8-harness test --case <ID> --pcap-dump /tmp/case.pcap`
  writes every captured frame (post-BPF, so just the per-case scope) to
  the path. Useful for diffing positive vs negative runs.
- Whole orchestrator run:
  `sudo dut/env/orchestrator/target/debug/tc8-orchestrator --log-dir /tmp/logs ...`
  keeps each case's `<case>.{harness,dut}.log`, and forwards a per-case
  `--pcap-dump` (`<case>.pcap`) and `--state-stream` (`<case>.states.ndjson`).
- Watching a case run: `tc8-harness test --case <ID> --state-stream <file>`
  appends one JSON object per line as the case runs: `case_begin` at setup,
  `stimulus_begin` / `stimulus_end` around the tester's stimulus with one `tx`
  line per frame the tester sent between them (`emitter` or null, `transport`,
  `dst`, `bytes`; at most 1000, then `tx_suppressed`), then the machine's
  `start` line (initial state), one `transition` line per step (`step`,
  `trigger`, `from`, `to`, `pcap_frame_idx`, `t_us`), and an `end` line
  (`final_state`). State and trigger names are the SCXML ids `trace.json`
  carries. It is progress, never the verdict: a missing or truncated file
  changes no result, and the file may stop without an `end` line. The path
  must be a regular file.
  The DUT's side comes from a passive observer: a separate read-only capture
  handle on the interface, under the case's own filter, so it needs no help
  from the capture the verdict rests on. Each frame it sees is one `frame`
  line (`src_ip`, `dst_ip`, `proto` udp/tcp/other, `src_port`, `dst_port`,
  `len`; `t_us` is the kernel capture time, not the write time; at most 5000,
  then `frame_suppressed`). Only the headers are read; a frame's meaning is in
  the saved pcap. If the handle cannot be opened the run goes on and the
  stream says so once with `observer_unavailable`.
  A case may also carry its specification's own numbered procedure
  (`kSpec`, `sce_integration/spec_steps.h`): a `spec` line after `case_begin`
  lists the steps and the items to verify, `tx` lines made inside a
  `TxSpecStep` scope carry `spec_step`, and a `transition` line carries the
  step the case's table maps it to (by the states it leaves and arrives at and
  its event; no match, or two rows that disagree, leaves it out). The text is
  the case's own and is passed through untouched, so the harness holds none of
  it; a table naming a state the machine lacks is reported once as
  `spec_invalid`. A case with no table writes none of this.
  The `machine` line also carries the machine's own transitions (`from`, `to`,
  `event`, and `index` within the state) when its SCXML declares
  `sce:transition-table="emit"`; without that declaration the member is
  `null`, which means "not known", never "none". A `to` or `event` the machine
  has no single id for (no target, a wildcard, several events) is `null`. A
  table that names a state or event the machine lacks is not written; the
  member is `null` and `transitions_invalid` follows. With a table the line
  also carries `source_hash`, the digest of the SCXML it was generated from;
  a reader that holds the SCXML compares it with the first line of
  `sce-codegen transition-table --header <file>`.

### JUnit XML for CI consumers

```sh
sudo dut/env/orchestrator/target/debug/tc8-orchestrator --workers 4 --junit-xml /tmp/tc8-smoke.xml
```

Emits a Surefire-shape `<testsuites><testsuite><testcase>` document that
`dorny/test-reporter` (and GitLab / Jenkins surefire collectors) consume
directly. Per-worker fragments are aggregated post-`wait`; a failure in
worker N does not prevent worker M's records from landing in the XML.

### Common gotchas

| Symptom                                                                   | Cause                                                                                                    | Fix                                                                                                      |
|---------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------|
| `tester→dut ping failed` during `setup-netns.sh`                          | Stale veth from a prior crash                                                                            | Re-run `cleanup.sh`; if that fails `sudo ip link del veth-tester` then retry                             |
| First case after a fresh netns hangs ~5 s                                 | Linux STALE→DELAY→PROBE on the DUT neigh entry                                                           | `setup-netns.sh` already widens `delay_first_probe_time=30`; no action needed                            |
| `--workers 4` smoke flakes on TCP retransmit timing cases                  | pcap-delivery jitter under load                                                                          | Those cases (RETRANSMISSION_TO_03..06) migrated to kernel-side `OpQueryTcpInfo` — not jitter-sensitive   |
| vsomeip clients can't find each other after a kernel update               | UDS / shm leftover in `/tmp/tc8-vsomeip.$$`                                                              | The scratch is PID-scoped; rerun the orchestrator, the next invocation gets a fresh PID dir              |
| `quilt push -a` returns 2, reversed-patch or "already exists" errors       | Patched / patch-created sources or stale `.pc/` from a prior run                                         | `setup-vsomeip.sh` resets tracked files + cleans untracked (except `build/`) first; by hand: `git -C third_party/vsomeip checkout -- . && git -C third_party/vsomeip clean -fdx -e build` |
| `--negative` row passes (i.e. doesn't fail) when expected to fail         | `expected.*` cond became trivially-true                                                                  | This is exactly the regression class `--negative` exists to catch — fix the SCXML cond                   |

## Testing against a real target ECU

The harness was designed so the SCXML cases describe *wire behaviour*,
not host-or-firmware behaviour. Pointing it at a real ECU is therefore a
configuration change, not a code change: replace `tc8-dut` with your
target firmware, replace the veth pair with a physical NIC, and supply
DUT-specific `--expect` tokens.

### Topology

```mermaid
flowchart LR
  subgraph Tester["tester host (Linux PC)"]
    direction TB
    harness["build/tc8-harness test<br/>--case &lt;ID&gt; -i eth1 --expect …"]
    nic["eth1: 172.16.0.1/24<br/>(or your topology IPs)"]
    harness --> nic
  end
  subgraph DUT["DUT (target ECU)"]
    direction TB
    fw["vendor firmware<br/>OA TC8 v3.0 stack<br/>SOME/IP service"]
    ut_opt["Upper Tester (optional)<br/>UDP:30600"]
    fw --- ut_opt
  end
  nic <-->|ethernet cable| fw
```

The tester runs the *exact same* `tc8-harness` binary as in the netns
case. The only conceptual swap is the DUT: instead of `tc8-dut`
firmware running inside `tc8-dut` netns, the DUT is a separate device on
the wire.

### Tester host setup

Run as root (or under a user with `CAP_NET_ADMIN` + `CAP_NET_RAW`) on
the tester host.

```sh
# 1. Pick a dedicated tester NIC. The harness opens it in libpcap
#    promiscuous mode + BPF filters, so co-existing traffic is fine,
#    but isolated wiring keeps the verdict deterministic.
TESTER_IF=eth1

# 2. Configure tester IP. Match the subnet you assigned to the DUT.
sudo ip link set "$TESTER_IF" up
sudo ip addr add 172.16.0.1/24 dev "$TESTER_IF"

# 3. Add the SOME/IP-SD multicast route (vsomeip default group).
sudo ip route add 224.0.0.0/4 dev "$TESTER_IF"

# 4. Disable TX checksum offload — the wire must carry the final L4
#    checksum so TCP_CHECKSUM_03 and friends can assert it.
sudo ethtool -K "$TESTER_IF" tx off

# 5. Suppress kernel-side unicast NUD_PROBE (so the tester kernel
#    doesn't ARP-probe the DUT during absence-windows of ARP §4.2.4.2
#    cases — they would race the SCXML guard).
sudo sysctl -w "net.ipv4.neigh.${TESTER_IF}.ucast_solicit=0"

# 6. Pin the DUT MAC permanently on the tester. Replace <DUT_MAC>.
#    This prevents the tester kernel from racing the harness's
#    "DUT emits own Request" pass-guards (ARP_07..15, Group C).
sudo ip neigh replace 172.16.0.2 lladdr <DUT_MAC> nud permanent dev "$TESTER_IF"
```

Steps 4-6 mirror the netns-side knobs `setup-netns.sh` already applies
inside the `tc8-tester` namespace. They are necessary for green ARP /
TCP runs and are *not* spec violations: the spec assertions concern DUT
behaviour, and the tester-side knobs only keep the tester kernel from
generating its own conflicting traffic.

### DUT-side prerequisites

For each TC8 category, the DUT must:

| Category                                  | Required DUT capabilities                                                                            |
|-------------------------------------------|------------------------------------------------------------------------------------------------------|
| §4.2 ARP                                  | RFC 826 ARP responder; configurable static IP                                                        |
| §4.3 ICMPv4                               | RFC 792 echo / unreachable / parameter-problem / timestamp; correct PACKET_HOST gating               |
| §4.4 IPv4                                 | RFC 791 forwarding/options/reassembly per spec; UT for ADDRESSING_01/02 + FRAGMENTS_05               |
| §4.5 IPv4 Link-Local                      | RFC 3927 PROBE / ANNOUNCE / CONFLICT; UT for §4.5 cases (`OpStartLLAutoconf`, `OpAbortLLAutoconf`)   |
| §4.6 UDP                                  | RFC 768; UT for caller-specified Source/Destination IP (UI_07/_08) + receive-port count (UI_01)      |
| §4.7 DHCPv4 client                        | RFC 2131 INIT → SELECTING → REQUESTING → BOUND → RENEWING → REBINDING; UT for `OpStartDhcpClient`    |
| §4.8 TCP                                  | RFC 793 + 6298 + 1122; UT for open / close / send / recv / abort / TCP_INFO (`OpOpenTcpSocket`…)     |
| §5.1.5 SOMEIPSRV (SD + format)            | vsomeip-compatible SOME/IP-SD; OfferService, FindService, SubscribeEventgroup, IPv4 Endpoint Options |
| §5.1.6 SOMEIP_ETS                         | a SOME/IP service exposing the methods enumerated in `dut/ets/`                                       |

Wire-only categories (ARP / ICMPv4 / IPv4 / TCP basics / SOMEIPSRV /
SOMEIP_ETS) do not require any Upper Tester support. Plug in a
conforming DUT and run the case — verdict is derived from observed
frames alone.

### Which cases require the Upper Tester?

The Upper Tester (UT) is a tester-issued RPC channel over UDP:30600.
TC8 §4.8.5 mandates "a separate UDP port" and leaves the wire format
unspecified; this harness defines a 20-opcode binary protocol in
`include/tc8/upper_tester_protocol.h`. If your target ECU does not
implement the UT, you can still run most of the corpus.

| TC8 sub-area                       | UT needed? | Opcodes used                                          | What to do if your DUT doesn't implement UT                                                          |
|------------------------------------|------------|-------------------------------------------------------|------------------------------------------------------------------------------------------------------|
| §4.2 ARP                            | No         | —                                                     | nothing — runs against any RFC 826 responder                                                         |
| §4.3 ICMPv4                         | No         | —                                                     | nothing                                                                                              |
| §4.4 IPv4 (HEADER / FRAGMENTS most) | Partial    | `OpTriggerSendUdp`, `OpGetReceivedUdp` (for ADDRESSING_01/02 + FRAGMENTS_05) | implement those two opcodes; ~25 / 30 cases run UT-free                                              |
| §4.5 IPv4 Link-Local                | Yes        | `OpStartLLAutoconf`, `OpStartLLAutoconfBuggy`, `OpQueryLLAddress`, `OpAbortLLAutoconf` | implement opcodes 0x0C…0x0F, or `--exclude-linux-known-fail`-style skip the cluster                  |
| §4.6 UDP                            | Mostly No  | `OpCreateUdpReceivePorts` (UI_01), `OpTriggerSendUdp` (UI_07/_08) | implement 0x02 / 0x14 for those three rows; rest is wire-only                                        |
| §4.7 DHCPv4 client                  | Yes        | `OpStartDhcpClient`, `OpQueryDhcpLease`, `OpAbortDhcpClient` | implement opcodes 0x10…0x12 driving your DHCP client                                                 |
| §4.8 TCP basics / closing / RTO     | Yes        | `OpOpenTcpSocket`, `OpCloseTcpSocket`, `OpQueryTcpEstablished`, `OpSendTcpData`, `OpReceiveTcpData`, `OpShutdownTcpSocketWr`, `OpAbortTcpSocket`, `OpSendTcpDataPattern`, `OpReceiveTcpDataOob`, `OpQueryTcpInfo` | implement opcodes 0x03…0x0B + 0x13                                                                   |
| §5.1.5 SOMEIPSRV                    | No         | —                                                     | runs against any vsomeip-compatible service                                                          |
| §5.1.6 SOMEIP_ETS                   | No         | —                                                     | runs against a service exposing the ETS method set; no UT round-trips                                |

Read `include/tc8/upper_tester_protocol.h` for the exact wire-format of
each opcode (every opcode comment cites the TC8 § that drives it).
`src/upper_tester/ut_server.cpp` is the reference implementation — port the
dispatch loop and per-opcode bodies onto your
ECU's RTOS / lwIP / etc. The transport is UDP unicast to the DUT IP on
port 30600; no SOME/IP framing.

### Skipping case clusters you can't run

`docs/spec/inventory_overrides.json` carries two axes:

- `expected: false` — case is deferred (out of scope this release, future
  session, or unimplementable on the overrides file's target DUT).
- `platform_known_fail: true` — case fails specifically because of a
  platform deviation from RFC behaviour on the overrides file's target
  DUT (the default file describes the Linux reference DUT). A strict-RFC
  DUT will pass.

Each DUT platform owns one overrides file: the default
`docs/spec/inventory_overrides.json` describes the Linux reference DUT,
and `--inventory-overrides PATH` swaps in another platform's file (e.g.
an OEM target ECU or the in-repo lwIP fixture).

`--list-cases --exclude-platform-known-fail` drops the known-fail set of
the active overrides file from the listing — useful when you point the
harness at a different target and want to see only the cases your DUT
should be able to pass. Pair with `--exclude-deferred` for the full
CI-smoke skip list.

### Running a single case against a real DUT

```sh
sudo ./build/tc8-harness test \
    --case SOMEIPSRV_FORMAT_01 -i eth1 -t 30 \
    --expect service_id=0xABCD \
    --expect instance_id=0x0010 \
    --expect major_version=2 \
    --expect ttl=5 \
    --expect minor_version=0 \
    --expect eventgroup_id=0x0001 \
    --expect dut_iface_ip=172.16.0.2 \
    --expect udp_port=30502 \
    --expect tcp_port=30501 \
    --expect sd_multicast_ip=224.244.224.245 \
    --pcap-dump /tmp/dut_format_01.pcap
```

Mandatory flags:

- `-i / --interface` — tester NIC name.
- `--case / -c` — exactly one case ID.

Mandatory `--expect` keys depend on the case. Default `--expect`
values come from `dut/dut_service/vsomeip.json` and `dut/ets/ets.fidl`
(the orchestrator derives them in `dut/env/orchestrator/src/dispatch.rs`).
For a third-party DUT, pull the values from your own SD configuration:

| `--expect KEY=VALUE`             | Pulled from                                                                                  |
|----------------------------------|----------------------------------------------------------------------------------------------|
| `service_id`                     | OfferService Service-ID field                                                                |
| `instance_id`                    | OfferService Instance-ID field                                                               |
| `major_version` / `minor_version`| OfferService Major/Minor                                                                     |
| `ttl`                            | OfferService Entry TTL                                                                       |
| `eventgroup_id`                  | SubscribeEventgroup Eventgroup-ID                                                            |
| `dut_iface_ip`                   | DUT IPv4 Endpoint Option address                                                             |
| `udp_port` / `tcp_port`          | DUT IPv4 Endpoint Option UDP / TCP port                                                      |
| `sd_multicast_ip`                | SD multicast group the DUT replies to FindService on (vsomeip `service-discovery.multicast`) |
| `mcast_ipv4` / `mcast_port`      | Multicast eventgroup option address / port (only used by OPTIONS_11/14)                      |
| `arp.dut_iface_ip` / `…_mac` / `arp.tester_ip` / `arp.tester_mac` | ARP §4.2 verdict literals (orchestrator L2/L3 identity surface, `dispatch.rs`) |

Other flags worth knowing:

- `--stimulus-wait 1500 --stimulus-retry 1000 --stimulus-emits 2` — boot
  sequence pacing. tc8-dut's vsomeip bootstrap is ~1 s; widen these if
  your DUT's SD `initial_delay` is longer (e.g. AUTOSAR PDU stacks
  sometimes hold off >2 s).
- `-t / --timeout` — wall-clock cap per case (defaults to 30 s; raise
  for cases with deliberate ~60 s wall behaviour like TIME-WAIT exits).
- `--interface-secondary veth-tester2` — Topology 2 second interface
  (only `USAGE_01` needs this).

### Live monitor mode

```sh
sudo ./build/tc8-harness live -i eth1
```

Opens the NIC in pcap-promiscuous + applies the default SOME/IP BPF
filter (`bpf::someip()`). Useful for sanity-checking the wire before a
case run — you should see OfferService notifications cycling at the
DUT's SD `cyclic_offer_delay`. `-f` overrides the BPF if you want to
narrow further. This is observation only — no SCXML, no verdict.

### Replaying an offline pcap

```sh
./build/tc8-harness replay /tmp/captured.pcap
```

Feeds an existing pcap through the same dissection / dispatch pipeline.
Useful for triaging a failing case offline: capture once with
`--pcap-dump`, then replay against modified SCXML guards without
re-stimulating the DUT. No `--case` flag — replay runs the live-capture
shape (dissect + console log), not a test case verdict.

### Building a one-off DUT image

The in-tree `tc8-dut` is the reference Linux firmware. CMake builds it
unconditionally when you build the harness:

```sh
ls build/dut/dut_service/tc8-dut    # the firmware binary
```

For cross-compiling to an embedded target, point CMake at your toolchain
file as usual. `tc8-dut` itself depends on vsomeip, CommonAPI, and
Boost — these need to be built for the target first.

### Quick smoke against a real DUT

If your DUT only needs the wire-only category (most ARP, ICMPv4, IPv4,
SOMEIPSRV cases), the fastest verification path is:

```sh
# 1. List cases that DON'T require UT or Linux-DUT compromises.
./build/tc8-harness test --list-cases \
    --exclude-deferred --exclude-linux-known-fail \
    > /tmp/runnable.txt

# 2. Run each case sequentially. (Adapt to your iface / --expect set.)
while read CASE_ID; do
    sudo ./build/tc8-harness test --case "$CASE_ID" -i eth1 -t 30 \
        --expect service_id=0xABCD --expect …
done < /tmp/runnable.txt
```

For DUTs that implement the UT, drive the full corpus with the
orchestrator's `external` topology (`--topology external --topology-conf`)
— it skips netns provisioning, targets a persistent DUT on your physical
NIC, and drops the `ip netns exec` wrappers. The shape is otherwise
identical to the single-pc run.

## Embedding tc8-harness (out-of-tree OEM cases)

tc8-harness can be consumed as a pinned dependency — FetchContent,
git submodule, or vendored snapshot — without forking it. Two CMake
cache variables inject cases from outside the source tree:

| Variable | Semantics |
|----------|-----------|
| `TC8_EXTRA_CASE_DIRS` | `;`-separated directories, each containing **new** case subdirectories shaped like `tests/<case_id>/`. A name collision with an in-tree case is a configure error. |
| `TC8_CASE_OVERRIDE_DIRS` | `;`-separated directories whose case subdirectories **replace** the in-tree `tests/<case_id>/` of the same name. A name that matches no in-tree case is a configure error. |

Traits header resolution for every collected case tries
`<case_dir>/<case_id>.h` first, then falls back to
`src/sce_integration/include/sce_integration/cases/<case_id>.h`. So:

- **SCXML-only override** — ship only `<id>.scxml`; the in-tree traits
  (stimulus, BPF group, verdict strings) are reused. Use this to adjust
  verdict conditions for a DUT whose behaviour deviates from the
  in-tree assumptions.
- **Full replacement / new case** — ship `<id>.scxml` + `<id>.h`. The
  out-of-tree traits header sees the same include paths as in-tree
  cases (`src/`, `include/`), so it can reuse the trait bases, stimulus
  builders, and `TC8_REGISTER_CASE()` registrar.

The donedata audit the in-tree cases pass (verdict classes and roles, the
`observed_quiescence` reach and bound rules, one event name per window) runs
on an out-of-tree root too: `python3 tools/verdict_drift_audit.py --case-dir
<dir>` audits every `<case_id>/<case_id>.scxml` under it (repeat the flag per
root; an `.alias`-only case runs an in-tree machine and is skipped).

If an out-of-tree case needs a capture filter outside the closed
`BpfGroup` enum (e.g. an OEM protocol on a non-standard port), declare an
optional `static constexpr std::string_view kBpfExpression` in its traits
header — it is used verbatim instead of the `kBpfGroup`-derived filter,
so no edit to core `bpf_filter` is needed. Precedence is `-f/--bpf` >
`kBpfExpression` > `kBpfGroup`; the first two are passed to libpcap as-is,
so a custom filter owns its own VLAN-awareness (wrap it `(X) or (vlan and
(X))` if tagged traffic must match).

A case whose precondition is itself a DUT-control request — install a
static ARP entry, then assert the DUT sends no ARP Request — must not
grade what the DUT emitted while that request was being answered. Its
traits declare `static void onStimulusApplied(Captured&, SM&,
std::string_view name)`: an awaited, named request's OK acknowledgement
is delivered there by name, at the acknowledgement's own position among
the captured frames, so the case opens its grading window exactly there
(`include/tc8/stimulus_marker.h`). The acknowledgement frame itself stays
out of the verdict, and the CLI admits the DUT-control port into the
capture filter for such a case. A refused or unheard request marks
nothing.

For DUT-specific runtime values the in-tree `--expect` key set doesn't
model (a deployment-varying OEM value — calibration id, OEM service
catalogue, per-bench address), an OEM `Expected` Context reads raw
`--expect-extra KEY=VALUE` tokens in its own `applyTestConfig` overload —
the same ADL seam `TestRunner` already uses to seed every context:

```cpp
namespace oem {
struct OemExpectations { std::uint32_t calib_id = 0; };
inline bool applyExpectToken(std::string_view tok, OemExpectations& e) {
    /* parse "oem.calib_id=..." into e; return whether consumed */
}
inline void applyTestConfig(OemExpectations& e, const tc8::TestConfig& cfg) {
    tc8::cli::applyExpectTokens(cfg.expect_extra_tokens, e);
}
}  // namespace oem
```

`--expect` keeps owning the closed in-tree key set (it errors on an
unrecognised key — the typo guard), so OEM keys ride the separate
`--expect-extra` channel and the OEM owns validation of its own
namespace. No edit to core `expect_parser` is needed.

Replacement happens at collection time, before codegen — exactly one
state machine per case id reaches the link, and the registry's
duplicate-id abort remains a backstop rather than the mechanism.

Consumer superproject sketch:

```cmake
include(FetchContent)
FetchContent_Declare(tc8-harness
    GIT_REPOSITORY <upstream-url>
    GIT_TAG        <pinned-tag>)
set(TC8_EXTRA_CASE_DIRS    ${CMAKE_CURRENT_SOURCE_DIR}/oem_cases)
set(TC8_CASE_OVERRIDE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/oem_overrides)
FetchContent_MakeAvailable(tc8-harness)
```

```
oem-conformance/            # OEM repository
├── CMakeLists.txt          # the sketch above
├── oem_cases/
│   └── oemx_link_01/
│       ├── oemx_link_01.scxml
│       └── oemx_link_01.h  # traits — required for new cases
└── oem_overrides/
    └── arp_03/
        └── arp_03.scxml    # SCXML-only — in-tree traits reused
```

Case ids must keep the `<CATEGORY>_<digits>` shape (compile-time
asserted), with directory names lowercased — OEM categories such as
`OEMX_LINK_01` group naturally in `--list-cases` output.

Spec coverage accounting integrates the same way. By default `--vs-spec`
compares the in-tree suite's registered cases against
`docs/spec/case_inventory.json` only, so OEM extension cases in that
suite surface under `registered-but-not-in-spec`. Pass
`--inventory-extra PATH` (repeatable) with an OEM-maintained inventory
JSON — same `cases` schema as the primary file — to merge those cases
into the gap report so they cross-check as in-spec instead:

```bash
./build/tc8-harness test --list-cases --vs-spec \
    --inventory-extra oem_cases/case_inventory.json
```

Every inventory file is ONE suite's catalog. A file with no root
`"suite"` belongs to the in-tree suite (as an empty
`TC8_EXTRA_CASE_SUITES` entry does); a file for an injected suite names
it, e.g. `{"suite": "vendorx", "cases": [...]}`. Within one suite the
case_ids must be disjoint (a collision is a hard error, mirroring the
`TC8_EXTRA_CASE_DIRS` collision policy); across suites the same id is
legal. A report is always about one suite: `--suite vendorx` measures
that suite's registered cases against its own catalog, and a case
registered in any other suite counts for nothing in it, whatever its id.

The override axes resolve the same way. OEM-specific skip/known-fail
policy can still ride the `--inventory-overrides` flag with an
OEM-maintained overrides JSON: a bare key (`"ARP_03"`) addresses the
in-tree suite's case and a qualified key (`"vendorx:ARP_03"`, the token
`--case` accepts) addresses the injected suite's. A same-id case in an
injected suite inherits no in-tree axis — not its stimulus overrides,
not its DUT flavor, not its known-fail excuse. A qualified key applies
only to a case some inventory holds, so pass the injected suite's
catalog with `--inventory-extra` wherever its overrides go;
`tc8-orchestrator` takes both flags and forwards them to every harness
call that reads the inventory.

### Case aliases — an injected id that IS an in-tree case

A third relationship, next to "new case" and "replaced case": the
injected suite's id is not a new test and not a modified one, it is the
in-tree case reported under the injected suite's identity. The case
directory holds one file and nothing else:

```
oem_cases/                  # a TC8_EXTRA_CASE_DIRS root with a non-default suite
└── oemx_tcp_04/
    └── oemx_tcp_04.alias   # one token: tc8:TCP_BASICS_04  (# comments allowed)
```

The alias id is the directory name upper-cased (`OEMX_TCP_04`). Configure
refuses an alias in the default suite, a target that is not an in-tree
case, and any file beside the pointer. At run time `oemx:OEMX_TCP_04`
runs the in-tree state machine with the in-tree traits, `--list-cases`
tags it `[alias of TCP_BASICS_04, surface <digest>]`, and a run prints
`alias_of :` naming the target whose verdict it reports.

The digest covers what the target executes as — its traits (topology,
capture filter, capabilities, control-plane role) and its execution axes
below — and deliberately not its SCXML text or prose, which change for
reasons that change nothing. Pin the value you reviewed with a second
line in the pointer file, `surface <digest>`; after a harness bump, an
alias whose target moved is listed `surface CHANGED: pinned …, now …`
and its run prints a warning. Drift is reported, never refused.

The inventory axes split by what each one describes:

| Axis | Resolved against |
|------|------------------|
| `expect_overrides`, the negative row(s), `vsomeip_cfg`/`vsomeip_env`, `timing_serial`, `requires_secondary_iface` | the **target** — an alias runs the target's stimulus against the target's DUT deployment, or it is not the same test |
| section, `expected`, `platform_known_fail` | the alias's **own** catalog entry — a deviation measured on one platform must not excuse another's row |

An alias's own overrides entry that declares an execution axis is refused
by every inventory reader, since it would be ignored: declare it on the
target, or author the case as a variant.

⚠ **An alias must ask exactly the question its target answers.** An id
that names one iteration of a target that runs several is not an alias:
the target's phases run in sequence and any non-pass final ends the
case, so a failure in an earlier phase would red an id that asked only
about a later one. Map such an id in documentation instead — "covered
by `tc8:<id>`, phase N" — citing a target `pass` freely and a non-pass
only when its final names that phase. `examples/demo-suite` carries two
aliases that CI builds and checks.

### Case-documentation site (`SITE_EXTRA_CASE_ROOTS`)

The Astro case-documentation site (`site/`) has the same overlay seam for
the content pipeline. `SITE_EXTRA_CASE_ROOTS` is a `:`-separated list of
content roots (shell-`PATH` style); unset ⇒ a public-only build is
byte-identical. Each root is self-describing and stays entirely in the OEM
repo — no OEM byte is ever written to the tracked public tree:

```
<root>/inventory.json            # extra cases (bare list or {"cases":[…]})
<root>/deprecated.json           # optional — same shape as docs/spec/deprecated_cases.json
<root>/inventory_overrides.json  # optional — {"overrides": {CID: {expected, defer_reason}}}
<root>/protocol_map.json         # optional — [{section_prefix, protocol_label}] for new sections
<root>/traits/<cid>.h            # TestCaseTraits header (same shape build_manifest.py parses)
<root>/scxml/<cid>.scxml         # case SCXML
<root>/pcap/<CID>.json           # optional — decoded-pcap JSON
<root>/locales/<lang>/<CID>.json # optional — per-locale (en/ko) override
```

A `pcap/<CID>.json` may additionally carry `pcap_url` (a fetchable location
for the capture, rendered as a download link) and `open_uri_template` (a
`{idx}`/`{frame}` template making each `#` cell a link, e.g. to a local
analyzer via a registered URI scheme). Both are optional and inert when
absent; `PacketCapture` in `site/src/lib/types.ts` declares both, and
`site/src/lib/pcap.ts` states which URI schemes are refused.

`build_manifest.py` merges each root's inventory into the spec-order list
and resolves that case's trait/SCXML/pcap under its owning root; extra
case_ids must be disjoint from the public set (a collision is a hard
error). Locale overrides are staged into the generated (git-ignored)
`site/src/data/extra_locales/` so the build-time `import.meta.glob` in
`overrides.ts` still resolves a fixed in-tree path. An OEM points
`REPO_URL`/`REPO_REF` (`site/src/lib/links.ts`) at its own repo so the
Sources links resolve, and deploys from its own Pages target:

```bash
SITE_EXTRA_CASE_ROOTS=/path/to/oem-content-root \
REPO_URL=https://github.com/oem/private-suite \
    npm --prefix site run build
```

### IEEE 802.1Q VLAN tagging

TC8 v3.0 defines no VLAN cases, but vehicle-Ethernet OEM profiles routinely
tag traffic (AUTOSAR `EthIf`). The harness is VLAN-transparent end to end so
an out-of-tree profile can observe and inject single-tagged (C-TAG, TPID
0x8100) frames without core changes:

- **Observe** — the dissector decodes the tag once per frame and exposes it
  as a `Dot1QTag vlan` field on every L2 frame variant (`ArpFrame`,
  `Ipv4Frame`, `Icmpv4Frame`, `UdpFrame`, `Dhcpv4Frame`, `TcpFrame`). An
  out-of-tree case's `cpp:` cond reads e.g. `frame.vlan.present` /
  `frame.vlan.vid` / `frame.vlan.pcp`. The inner protocol is decoded
  whether or not a tag is present (the Ethernet decoder reads one tag and
  the type behind it, `include/tc8/wire/ethernet_frame.h`).
- **Inject** — `tc8::stimulus::withDot1QTag(frame, pcp, dei, vid)` splices a
  tag into a built Ethernet frame; it composes with `sendRawEthernet`
  unchanged. The wire layout is shared with the decoder
  (`include/tc8/protocol_frames/dot1q_tag.h`) and pinned by a round-trip
  unit test.
- **Capture filter** — every `BpfGroup` filter is wrapped `(<expr>) or
  (vlan and (<expr>))` so a tagged frame is never silently dropped by the
  kernel BPF (a plain predicate reads L3 fields at fixed offsets the tag
  shifts). A `-f/--bpf` override is passed verbatim and not re-wrapped.
- **Topology** — the orchestrator stacks a VLAN subinterface and homes L3
  on it when a topology conf enables the 802.1Q profile (default off; the
  `netns.rs` `Vlan` branch). The harness still captures on the **bare veth** so the tag
  stays visible (libpcap on the subinterface would see the kernel strip
  it), while kernel-socket stimulus and the DUT egress are tagged because
  their address lives on the subinterface.

On a real NIC, disable RX VLAN offload (`ethtool -K <dev> rxvlan off`) so the
tag reaches libpcap in-band rather than being stripped into packet metadata.

## CI

Two workflows under `.github/workflows/` cover orthogonal slices of the test
matrix, a third publishes the build environment, and a fourth guards the workflow
files themselves:

| workflow                 | runner                  | scope                                                                                                  |
| ------------------------ | ----------------------- | ------------------------------------------------------------------------------------------------------ |
| `build-test.yml`         | `ubuntu-24.04` (hosted) | in [the build environment](#the-build-environment) (`scripts/tc8-env`): `cmake build` with the mock DUT → `ctest` → the gates → `--list-cases --vs-spec` drift gate; beside it, `scripts/tc8-env image check` holds `nix/image.lock` to the tree |
| `smoke-test.yml`         | self-hosted `[netns]`   | in the build environment: harness build → orchestrator build (`cd dut/env/orchestrator && cargo build`) → `ctest` → the wire lanes in a privileged container (`scripts/tc8-env --privileged`: positive + `--negative`, topologies, lwIP, testability checks) |
| `env-image.yml`          | `ubuntu-24.04` (hosted) | on `main`: publish the build environment's image and its source under a new recipe (`scripts/tc8-env image publish`) |
| `workflow-hygiene.yml`   | `ubuntu-22.04` (hosted) | `tools/workflow_runner_audit.py` — self-hosted runner trigger gate (below); runs on any change under `.github/workflows/` |

Every job runs its steps in the build environment's image, so none installs
anything on its runner: the SOME/IP stack, the generators and sce-codegen come
with the image, whose recipe changes with any of their inputs. No CI job reads or writes the host's
`/usr/local`: the self-hosted runner's may carry an operator-managed
SOME/IP stack, and a CI reinstall there would overwrite it (and a mid-suite
restore of it would swap the runtime under the DUT — both observed as mass
no-verdict smoke failures). The DUT and harness binaries carry a build-time
RPATH to the stack's prefix and its libraries carry `$ORIGIN`, so the DUT
binds the libraries it was built against.

### Self-hosted runner (`[netns]` label)

The wire lanes (smoke-test, lwip-sweep, pcap-refresh) build network namespaces,
veth pairs and tap devices and capture on them, which needs root and
`CAP_NET_ADMIN`/`CAP_NET_RAW`; GitHub-hosted runners cannot provide that. They
run in [the build environment](#the-build-environment)'s image as a privileged
container (`scripts/tc8-env --privileged`), so the host gives Docker and nothing
else. Provision a self-hosted runner once per host:

```bash
# 1. install the actions runner (per-GitHub docs) and register it with the
#    [self-hosted, netns] labels
# 2. install Docker Engine and let the runner account use its daemon:
sudo usermod -aG docker <runner-account>
# 3. `sudo systemctl enable --now actions.runner.<owner>-<repo>.<runner-name>.service`
#    (restart it after step 2 so the service sees the new group)
```

The daemon has to be rootful. The lanes mount a sysfs for each network namespace
they enter (`run-isolated.sh`, `ip netns exec`), and in a rootless daemon's
container the kernel refuses that mount: the container's `/sys` is the host's,
bound with submounts the new mount would uncover ("Mount too revealing").
Membership of `docker` is root on the host, which the lanes need anyway; it
replaces the sudoers fragment they ran through until 2026-12-21. What a privileged
container writes in the tree is root's, so each workflow creates its log
directories as the runner account first, and `git clean` can remove what the
lanes leave there.

#### Runner trigger gate

That host runs the suite as root with `CAP_NET_ADMIN`, so which events may
reach it is a security property, not a preference. `tools/workflow_runner_audit.py`
enforces it: **a job that is not provably on a GitHub-hosted runner may only be
triggered by events that need repository write access to raise** — `push`,
`workflow_dispatch`, `schedule`. Adding `pull_request:`, `pull_request_target:`,
`issue_comment:` or a chained `workflow_run:` to `smoke-test.yml`,
`lwip-sweep.yml` or `pcap-refresh.yml` now fails the commit. The rule used to
live only in a comment at the top of those files, which enforced nothing.

The check is fail-closed by design, so it also catches the variants a
`self-hosted`-literal grep misses: a runner addressed by its bare custom label
(`runs-on: netns`), a `runs-on:` that cannot be resolved statically
(`${{ inputs.runner }}`, a `fromJSON` matrix, a runner `group:`), a self-hosted
value hidden in a matrix axis, and a self-hosted job in a reusable workflow
whose caller carries the outside trigger. A GitHub-hosted image family the gate
does not yet know fails rather than passes; add it to `HOSTED_LABEL_RE`.

It runs in `.githooks/pre-commit` (the authorship-time block) and in
`workflow-hygiene.yml`, which triggers on any change under
`.github/workflows/` — deliberately not as a step in `build-test.yml`, whose
`paths-ignore` skips pushes touching only `pcap-refresh.yml`. CI runs
`--self-test` before the scan, because a scan passing on a broken analyzer is a
vacuous green.

Scope, stated plainly: this is a ratchet against maintainer-side drift, a
`--no-verify`, or a web-editor commit. It is not a defence against a live
attacker's first pull request — a fork PR that both adds the bad trigger and is
allowed to run executes on the runner in the same event that turns this gate
red, and a red gate does not un-run code. The control for that is the
repository's Actions setting *Require approval for all external collaborators*.

The harness's spec-coverage gate (`--list-cases --vs-spec --strict`)
runs in `build-test.yml` and currently emits a non-zero exit for the
~235 §4.6 UDP / §5 SOMEIP cases queued for future sessions. The CI step
is wrapped in `continue-on-error: true` until the team flips the gate
hard. Wall-time-deferred cases (`TCP_RETRANSMISSION_TO_08/_09`) are
already filtered via `docs/spec/inventory_overrides.json`.

## License

`tc8-harness` is licensed under the [Apache License 2.0](LICENSE).

Third-party components ship under their own licenses, retained in tree:

| Component | Location | License |
| --------- | -------- | ------- |
| SCE (SCXML Core Engine) | `third_party/sce/` | AGPL-3.0-only WITH SCE-Linking-Exception OR SCE-Commercial (`third_party/sce/LICENSE*`); see also [LICENSE-SCE-GRANT.md](LICENSE-SCE-GRANT.md) |
| pugixml (vendored via SCE) | `third_party/sce/third_party/pugixml/` | MIT (`LICENSE.md`) |
| nlohmann/json (vendored via SCE) | `third_party/sce/third_party/nlohmann_json/` | MIT (covered by `third_party/sce/LICENSE-THIRD-PARTY.md`) |
| CLI11 | `third_party/CLI11/` | BSD-3-Clause (`LICENSE`) |
| vsomeip (submodule) | `third_party/vsomeip/` | MPL-2.0 (`third_party/vsomeip/LICENSE`); harness patches under `patches/vsomeip/` retain MPL-2.0 inheritance |

SCE is used by `tc8-harness` to build and run its cases, and projects built on
`tc8-harness` use it the same way. [LICENSE-SCE-GRANT.md](LICENSE-SCE-GRANT.md)
is the SCE copyright holder's separate grant that lets those projects use SCE
through `tc8-harness` without a licensing question: it is not part of the
Apache License 2.0 above, and it does not cover SCE used outside `tc8-harness`
or a modified SCE.

Runtime dependencies are linked from the system (libpcap, libtins) or built
from the upstream sources `third_party/someip-stack.json` pins (Boost, CommonAPI
and its code generators) by `scripts/setup-someip-stack.sh`; consult those
projects for their respective licenses.
