# Changelog

All notable changes to nein are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [1.9.4] — 2026-12-24

**The toolchain moves from cyrius 6.7.18 to 6.7.24, and every dependency to its newest release that
builds on it.** No public function is added, changed or removed, and no answer changes: `dist/nein.cyr`
and `dist/nein-mcp.cyr` differ from 1.9.3's only in comments and the version line. On cyrius 6.7.18,
where daimon, stiva and aegis are pinned, the core bundle still builds and renders the same host firewall.

New are examples in the source that CI builds and runs, and a test that runs `nein_diff` from end to
end. **1,432 unit + 73 integration** assertions (was 1,432 + 41), 64 benchmarks, 7 fuzz drivers.

### Changed

| | 1.9.3 | 1.9.4 |
|---|---|---|
| cyrius | 6.7.18 | 6.7.24 |
| libro | 2.11.3 | 2.15.0 |
| majra | 2.13.0 | 2.13.1 |
| bote-core | 3.8.15 | 3.9.0 |
| sigil | 3.13.15 | 3.14.10 |
| patra | 1.16.6 | 1.17.3 |

What of this a caller of nein can meet:

- **Signing after `alloc_reset()`.** A program that resets the allocator got wrong public keys from
  sigil, and refusals of good signatures, until sigil 3.14.5. `dist/nein-mcp.cyr` leaves sigil to the
  host, so a host gets the fix with its own sigil pin.
- **The binary is smaller.** `src/main.cyr` built with `CYRIUS_DCE=1` is 29,176 bytes for x86_64
  (819,200 with 6.7.18) and 2,556,400 for aarch64 (3,702,496).
- **sigil's and patra's pins follow the same rule as the others:** the newest tag whose own cyrius pin
  is at or below nein's. Through 1.9.3 they followed the version the toolchain bundles, because that
  one was compiled whatever nein pinned. At 6.7.24 nein's pin is: `lib/sigil.cyr` is the 3.14.10 tag's
  bundle, where the toolchain has 3.14.9. sigil from 3.14.11 and patra from 1.17.4 pin
  cyrius 6.8.0 or later.
- **The supply-chain gate accepts four more stdlib modules** that arrive undeclared with 6.7.24:
  `alloc_scope`, `cpuid`, `tls_hostid` and `chrono_tz`. `docs/development/dependencies.md` says what
  brings each. `lib/` holds 69 files (was 71): bayan no longer includes its Unicode tables.
- **CI and the release workflow download cyrius's installer to a file and then run it.** Piped into
  `sh`, a failed download was an empty script, which succeeded, and the job stopped later at
  `cyrius: not found`. `CONTRIBUTING.md` gives the same recipe.
- The LICENSE notice now says version 3 only, as the manifest always did.

### Added

- **Runnable examples in the source.** Nine examples in eight modules (`validate`, `rule`, `nat`,
  `config`, `firewall`, `diff`, `error`, `sign`) show a call and what it answers: a rule and the line
  it renders to, a firewall refused for a `dnat` below a filter chain, a diff against a listing, a
  signed envelope refused in another scope and on replay. `scripts/doctest.sh` builds and runs each in
  CI with `cyrius doctest`, whose format the roadmap had been waiting for. The script counts the
  examples itself, because `cyrius doctest` drops one that has no `# === N` line without a word. A
  wrong answer, an example that does not compile, one without its answer line, and a tree without
  examples each fail it (tried).

### Fixed

- **The supply-chain gate failed at random on a busy machine**, in two places. Both piped a list into
  a reader that leaves at the first match (`grep -q`, `awk '… exit'`). The writer then dies of SIGPIPE,
  and under `pipefail` a match counts as a failure. One place called an accepted module "neither
  declared nor accepted" in 1 of 25 runs. The other ended the script at a dependency's name, with exit
  141 and no `FAIL` line: 3 of 18,000 lookups, and a run makes 25. It shows on demand with a manifest
  whose rows do not fit in a pipe, where 1.9.3's gate always stops and this one passes. Both read a
  here-string now. `bench-regression.sh` read its `[bench-regression-ack]` tag the same way, and
  `bench-track.sh` its pass line; both are repaired.
- **The bench gate failed on a busy machine with nothing slower.** Each benchmark was timed in one go,
  some in 3 ms, so each saw a different moment of the machine. The gate takes out what slows the whole
  suite alike, not what hits one benchmark. The suite now runs in 20 passes over all 64, with the same
  number of iterations in all. In 26 alternating pairs of runs at load 19 to 44 on 16 threads, each
  judged against its own suite's best, 15 runs of the old suite had a benchmark over its limit, 20
  different ones, and no run of the new suite had one. The gate also takes each benchmark's best of
  three runs. When something is still over a limit, it measures again, up to nine runs in all, before it
  fails. The limits are unchanged. A real slowdown still fails: in recorded runs with one benchmark at a
  time made 2.5 times slower, for each of the 56 that the gate's floors let it judge, it did in 279 of
  280 cases. `BENCH_RUNS` and `BENCH_MAX_RUNS` set the numbers, and `bench-track.sh` records the best of
  nine.
- **Two gates stopped before their own message.** `api-surface.sh check` failed on a changed surface
  without saying how to accept it. `bench-regression.sh` ended in bash's `unbound variable` where there
  was no baseline to read, and without a word when the benchmark run itself failed. Each says why now,
  and still fails.
- **Three README examples did not compile.** They bound the `Result` of `rule_matching_ports`,
  `apply_firewall` and `nein_diff` to one name, or called `payload()`, both gone since cyrius 6.6.0.
  Every snippet in the README was built and run. The dry-run text also said that a dry `nein_diff` does
  not touch nft; it reads the live ruleset.
- **The tests, the benchmark and the README's first program exit through `SYS_EXIT`**, not a literal
  60, which is Linux's number and not agnos's.
- **The type-check step no longer lets three kinds of warning through**: `return None();` in a
  pair-returning function, `refusing to overwrite stdlib leaf`, and `large static data`. cyrius 6.7.24
  gives none of them on this tree. A build that fails now prints its log. Checked with the real
  propagation trap added to `error.cyr`, which fails the step.
- **Statements that were no longer true.** `cyrius coverage` walks `src/` (it reported 1/1 = 100% when
  the coverage gate was written), and `cyrius doc --check` exits with the number of undocumented
  functions (it exited 0). agnos has a `fork` now; what it lacks is nftables. `src/` has three
  `#ifdef`s, all for agnos (the overview and ADR 0003 said none). The roadmap said that CI has real nft
  load every builder's output. It does not: those tests need nft and a user namespace, and print SKIP
  without them. The bench gate's limit for benchmarks under 1 µs is 90% (`CONTRIBUTING.md` said 50%). The
  dependency versions in the threat model were 1.6.5's.

### Tests

- **`tests/integration/diff_apply.tcyr`** (new, 32): `nein_diff`, `diff_apply` and
  `status_raw_ruleset` were called by no test, only their parts. A stand-in for nft answers the list
  and keeps what it is sent, so the test needs no root and no nft. It covers a chain in place, a dry
  run, the exact batch for a chain that differs, a refused batch, a failed listing and an empty op
  list. It also covers what must stop `nein_diff` before it applies anything, for real and on a dry run:
  a target that does not validate, a listing with an unbalanced quote, and a live rule without a handle.
  Each of 14 faults put into `diff.cyr`, one at a time, fails it.
- Coverage floors raised: API test coverage to **90%** (371/411, was 368), doc coverage to **20%**
  (83/411, was 80). `cyrius coverage --exec` finds that the tests enter 409 of 410 public functions.

### Performance

The same benchmark file from 1.9.3 on cyrius 6.7.18 and from this release on 6.7.24, 6 alternating
runs each, the best average of each. The machine was busy (load 70 to 85 on 16 threads), so read
these as sizes, not as exact values. 63 of the 64 benchmarks got faster, by 44% in the median. nein's
code is the same: this is the compiler, the stdlib and sigil.

| bench | 1.9.3 | 1.9.4 | |
|---|---:|---:|---|
| `verify_v2` | 11.0 ms | 1.75 ms | −84% |
| `sign_v2` | 3.79 ms | 1.11 ms | −71% |
| `firewall_1000_rules_render` | 2.96 ms | 1.06 ms | −64% |
| `firewall_1000_rules_validate` | 805 µs | 360 µs | −55% |
| `diff_compute/100_nft` | 459 µs | 284 µs | −38% |
| `rule_render/simple` | 997 ns | 767 ns | −23% |
| `mcp_gate_check` | 13 ns | 18 ns | +38% |

`mcp_gate_check` is the one that did not. Called in a loop of its own, the same function takes
10.4 ns where it took 16.0 ns, so the 5 ns come from where the benchmark's code lies.

**A 1.9.4 baseline is recorded** in `docs/benchmarks/history.csv` (64 benchmarks, the best of 9 runs of
the suite in passes, 2026-12-25T23:58:21Z, at load 14 to 16 on 16 threads). The bench-regression gate
passed against it in 12 of 12 runs at load 20 to 28. None had to measure again, and no benchmark was more
than 24.1% over, against limits of 80% and 90%. Compare releases by the table above and not by the two
baselines: they were recorded under different loads, and only this one in passes.

### Documentation

- **The roadmap loses two blockers.** cyrius parses TOML 1.0 now, and struct fields can be 8, 16 or 32
  bits wide. Both items say what is still missing: a schema, which is sutra's to design, and a check
  when a value is stored in a narrow field.
- `docs/guides/testing.md` has a section on writing an example.

## [1.9.3] — 2026-11-07

**Validation holds each rule to its table's family and to the hooks of the base chains that reach
it.** `firewall_validate` judged every rule on its own. So a rule nft refuses where it sits
validated, and the whole batch failed at apply. Examples: `ip saddr` in an ip6 table, conntrack in an
arp table, `reject with icmpx` in an ip table, `dnat` below a filter chain, 16 nested jumps. It was
measured first. A new integration test loaded every object, base-chain header and rule shape nein
renders in each of the six families, then under each base chain. 492 cases validated and never
loaded, and all are refused at validation now. The test's 3,557 cases agree with nft 1.1.7. The
roadmap item named only the reject reasons; the class was 197 family cases and 295 hook cases.
**1,432 unit** (was 1,327) assertions, a new nft integration test, `nft_load` now loads for real, 1
new benchmark.

No consumer contract changes and no new public functions. Every configuration refused now is one nft
always refused at apply. The test's NOTE direction (nein refuses what nft takes) reports 0, so a
configuration that applied through 1.9.2 still validates. daimon, stiva and aegis each build and
pass their suites against this release. No pin changes: every dependency is still at its latest
release.

### Fixed

- **Rules nft refuses in their table's family are refused** (found probing for audit P-8 in 1.9.2,
  LOW: each failed closed at apply). The probe found 197 of 684 cases that validated and did not
  load. The checks now applied:
  - **arp** has no ip / ip6 / tcp / udp / icmp header, conntrack, exthdr, reject, NAT or flowtable.
    `th dport`, `meta l4proto`, marks, limits, quotas, `vlan id` and interface names load there.
  - **netdev** has no conntrack, NAT or flowtable.
  - **bridge** has no NAT and no flowtable. ip / ip6 matches, conntrack and every reject load there.
  - **ip** has no ip6 match, exthdr, IPv6 NAT target or `icmpx` reject.
  - **ip6** has no ip match, `ip dscp`, `ip frag-off`, IPv4 NAT target, `icmpx` reject or ICMPv4
    reject reason. `icmp type` loads in ip6 and `icmpv6 type` in ip; nft takes both.
  - Set lookups follow their selector: `ip6 daddr @s` as `ip6 daddr`, `tcp dport @s` as `tcp dport`.
  - Ct timeout objects are refused in arp and netdev, and flowtables outside inet, ip and ip6.
- **Base-chain headers nft refuses in a family are refused.** inet, ip and ip6 take filter on any
  hook (ingress only in inet), nat on prerouting / input / output / postrouting, and route on output.
  arp takes filter on input and output. bridge takes filter on any hook but ingress. netdev takes
  filter on ingress. Through 1.9.2, `chain_header_validate` checked only that the type and hook were
  in range.
- **Rules are held to the base chains that reach them.** The kernel checks these when it binds
  chains, against every base chain that reaches a rule through `jump` / `goto`:
  - `dnat`, port-range `dnat` and `redirect` load only below a nat chain on prerouting or output;
  - `snat` loads only below one on postrouting or input, and `masquerade` only on postrouting;
  - `reject` loads anywhere but postrouting, and in a bridge table only at prerouting or input;
  - `flow offload` loads only at forward;
  - more than 15 nested jumps are refused ("Too many links"), and a reachable cycle is one;
  - a jump or goto to a base chain is refused, even from a chain no base chain reaches.

  `firewall_validate` walks each base chain's reach. It checks each rule there once per base chain,
  and walks a chain again only when it is reached deeper. A regular chain no base chain reaches is
  not checked, by the kernel or by nein. A jump to a chain the target does not declare is followed
  no further: that chain may exist live. A cycle no base chain reaches loads, and validates.

### Changed

- **`tests/integration/nft_load.tcyr` loads for real** (`nft -f` in a throwaway namespace). It used
  `nft -c` from 1.8.2 to 1.9.2. Check mode parses and asks the kernel for the objects, but skips the
  kernel's chain validation: `dnat` in a filter chain, `masquerade` at nat input, `flow offload` at
  input, a jump to a base chain and 16 nested jumps all pass `nft -c` and fail a load. No builder
  was affected; each loads for real, and `diff_converge` has loaded them since 1.9.2.

### Tests

- **`tests/integration/nft_family.tcyr`** (new) runs the installed nft inside `unshare -rn`, loading
  for real, and SKIPs where it cannot. Locally it reports 3,557 agree, 0 failed, 0 notes in about
  15 s. It has five parts:
  - table objects × families;
  - base-chain headers (3 types × 6 hooks) × families;
  - 87 rule shapes and NAT forms × families, in a regular chain;
  - each shape that loads in a family, under each header that family takes. These are batched, and
    a refused batch is bisected to the shape;
  - 17 jump cases: through jump and goto, from one base chain or two, 15 and 16 deep, reachable and
    unreachable cycles, jumps to base chains, a 12-level diamond, and a chain reached shallow first
    and deep later.

  It FAILs when nein takes what nft refuses and NOTEs the reverse. Before building on `nft -c`, the
  whole regular-chain matrix was run both ways: every verdict was identical, and every base-chain
  refusal came from a real load alone.
- `tests/nein.tcyr` **1,327 → 1,432**, one new group, `family_validity`:
  - each family rule at a family that refuses it and one that takes it;
  - each header rule;
  - each statement at the hooks it takes and refuses, in inet and outside it;
  - the jump cases, including the deeper second path;
  - a direct test of the chain-name index (200 names in 512 slots, each found at its own index);
  - that every builder still validates.
- **Checked against broken code.** 50 mutants of the new checks. 48 failed the suite at once. The two
  that survived were test gaps, and both fail now:
  - the flow-offload hook check outside inet (every test of it had used an inet table, which takes
    a fast path);
  - the index's collision probing.

  A first run also found a redundant check: snat's target family, which `nat_validate` already holds
  to its source's. It was removed.
- Coverage floors unchanged: API test coverage **89%** (368/411; no public fn added), doc coverage
  **19%** (80/411).

### Performance

Against the 1.9.2 baseline on the same machine (factor 0.960×), 63 of 63 benchmarks were compared
with 0 regressions. **A 1.9.3 baseline is recorded** in `docs/benchmarks/history.csv` (64
benchmarks, 2026-11-08T06:33:14Z), and the bench-regression gate passes against it: 64 of 64, 0
regressions.

| bench (A/B, 3 rounds each) | 1.9.2 | 1.9.3 | |
|---|---|---|---|
| `firewall_validate` | 2.15 µs | 2.55 µs | +19%: three small tables, each now indexed and walked |
| `firewall_1000_rules_validate` | 283 µs | 324 µs | +15%: each rule's family check, one scan with the jump lookup |
| `engine_100_agents_validate` | 662 µs | 762 µs | +15%: 200 jumps resolved through the name index |
| `bridge_large_validate` (new) | 82 µs | 92 µs | +12%: nat chains whose NAT rules the walk checks |

Notes on how these were measured:
- **The A/B rows** run the current bench file against 1.9.2's sources and 1.9.3's.
- **The first version cost far more.** It resolved each jump by scanning the chain list and
  scanned every rule three times in two passes. That made `engine_100_agents_validate` 4× slower
  (2.65 ms) and the 1,000-rule validate +49%.
- **What brought it down:**
  - a chain-name index local to `firewall.cyr` (open addressing on a djb2 hash, so no stdlib
    `hashmap` leaf joins `dist/nein.cyr`'s sidecar), which took the engine to +24%;
  - one scan per rule for its family, its hook needs and its jump target, folded into
    `firewall_validate`'s existing rule loop;
  - an inet fast path that only looks for hook-restricted statements. inet refuses none of the shapes
    nein renders.

### Documentation

- Threat model T-1: "and loadable where it sits", covering the family, header and hook checks, and
  the residual of one nft and one kernel.
- Audit report: the family class fixed (197 + 295 cases), and `nft_load`'s check mode recorded and
  fixed.
- Roadmap: the family item removed. New items: what the family check does not model (verdict-map
  jumps, undeclared targets, `match_raw`, older kernels). The re-probe item covers `nft_family`, and
  consumer adoption is updated to 1.9.3.
- `traps.md`: `nft -c` is not a load.
- `testing.md` (`nft_family`, `nft_load` loading for real, counts), `SECURITY.md`, `overview.md`,
  `capability-map.md`, `dependencies.md`, `supply-chain-policy.md`, `mcp-host-integration.md`,
  README, CONTRIBUTING, CLAUDE.md, `doc-health.md`.

## [1.9.2] — 2026-11-07

**`nein_diff` stops rebuilding chains that are already in place** (audit P-8). nft lists a rule in its
own spelling, not the one it was given, and the diff compared the two byte for byte. So every chain
holding a rule nft re-spells was deleted and re-added on every diff: its handles moved and its counters
reset. That covers a `/32` address, a mark, an upper-case IPv6 address, a one-state `ct state { new }`,
and every `counter`. A new integration test has real nft list what nein applied: 27 of the 86
single-rule chains in its shape corpus churned, and 2 of the 8 builders (bridge and NAT). All of
them converge now. Two rule shapes that validated but that nft refuses are fixed on the way. bote
**3.8.9 → 3.8.15**. **1,327 unit** (was 1,145) assertions, a new nft integration test, 4 new
benchmarks, API test coverage **71% → 89%**.

No consumer contract changes, and the ruleset nein renders and applies is byte-identical except for
`quota … gbytes`, which nft could never load (see Fixed).

### Fixed

- **The live diff compares in nft's spelling** (audit P-8, LOW: churn, not a security issue).
  `tests/integration/diff_converge.tcyr` loads each ruleset into real nft 1.1.7, lists it back as
  `nein_diff` does, and diffs it against itself. Through 1.9.1 that diff was not empty for:
  - addresses: `/32` and `/128` are dropped, IPv6 is lower case and `::`-compressed the way inet_ntop
    does it, and host bits under a prefix are masked (`10.0.0.1/24` lists as `10.0.0.0/24`);
  - **`counter`**, which lists with its values (`counter packets 6 bytes 504`), so every chain with a
    counter rule was rebuilt and its counters zeroed on every diff;
  - `ct state { new }` (lists as `ct state new`), and several states in value order;
  - `tcp flags { syn }` (lists as `tcp flags == syn`), and several flags in value order;
  - marks (`meta mark 5` lists as `meta mark 0x00000005`, also `meta mark set` and `ct mark set`);
  - `ip dscp 46` (lists as `ef`, and so on for every named DSCP value, the rest as `0x%02x`);
  - quotas (`until` is the default and lists as nothing; `2048 kbytes` lists as `2 mbytes`);
  - `meta pkttype unicast` (lists as `host`) and `meta l4proto icmpv6` (lists as `ipv6-icmp`);
  - `reject with icmp type X` (lists as `reject with icmp X`, and `port-unreachable` in an ip table
    lists as a bare `reject`);
  - `log … level warn` (warn is the default and lists as nothing);
  - NAT: `dnat ip to` / `snat ip to` in an ip or ip6 table (lists as `dnat to`), a port-range map
    (`172.17.0.3:tcp dport map`, not `172.17.0.3 : tcp dport map`), and a port-less IPv6 target
    (unbracketed). This hit **the bridge builder** (every container port mapping) and the NAT builders.

  The diff now renders each target rule in the spelling nft lists it in, for the comparison only.
  The ruleset it applies is unchanged. On the live side it drops counter values and quota usage,
  outside quoted strings only. All 8 builders, an 87-chain corpus of one chain per match and verdict
  shape across inet, ip, ip6 and bridge tables, and 400 generated addresses now diff as in sync, and
  each converges from a perturbed state through applied ops.
- **`quota … gbytes` renders as mbytes** (found by the new test, LOW). nft 1.1.7 has no `gbytes`
  (`expected any of: bytes, kbytes, mbytes`), so a rule with `QUNIT_GBYTES` failed the whole batch
  at apply. It renders as `N*1024 mbytes`, the same quota. A quota whose byte count would pass
  2^63 is refused at validation.
- **`EXT_AUTH` is refused at validation** (found by the new test, LOW). `exthdr auth exists` is a
  syntax error in nft 1.1.7, whose `exthdr` takes hbh, rt, frag, dst and mh. Through 1.9.1 a rule
  with it validated and then failed the batch. The constant stays, and `cfg_parse_ipv6_ext_hdr("auth")`
  still returns it.

### Changed

- **What "in sync" means.** A chain is still compared as an ordered sequence, and any difference
  still rebuilds it. What changed is the spelling compared: the target is rendered in nft's spelling
  (`_rule_render_canon` / `_nat_render_canon`, given the table's family), and live bodies lose counter
  and quota state. Every rewrite is one nft makes to the same rule, so none changes what a rule
  matches. A spelling nein predicts wrongly costs what every diff cost through 1.9.1, a rebuilt
  chain. It cannot make two different rules compare equal. See threat model T-2.
- **`LiveRule` grows two internal fields** (40 → 56 bytes): the comparison form, and a target rule's
  source, so the diff renders a body as written only for the rules it adds. The accessors and
  `diff_target_rules` are unchanged, and `diff_target_rules` still returns bodies as written.
- The diff module's header no longer describes the pre-1.6.10 matching ("conservative but always
  correct"). It now describes the order-preserving, nft-spelling comparison.

### Changed — pins

bote-core **3.8.9 → 3.8.15**. These releases enforce more of JSON Schema in bote's validator:
`pattern`, `multipleOf`, `patternProperties`, `format`, dynamic references and `unevaluated*`.
Registration also refuses schemas the official client cannot compile. nein's tools declare empty input
schemas, so none of it reaches their arguments. The handler ABI and the stated minimum cyrius (6.7.13)
are unchanged, and bote 3.8.15 pins cyrius 6.7.18, libro 2.11.3 and majra 2.13.0 like nein. It also
fixes a dispatcher's plain form keeping each call's allocations (up to 12.8 MB for one call in 3.8.11),
which is a host's concern. `bote-core.cyr` grows from 10,922 to 17,340 lines. The lock moves by two
lines (commit and bundle hash). It was re-resolved from an empty `lib/` and is byte-identical on a
second pass. Every other pin was already its repo's latest release.

### Tests

- **`tests/integration/diff_converge.tcyr`** (new) runs the installed nft inside `unshare -rn` and
  SKIPs where it cannot, as `nft_load` does. Locally it reports 19 checks, 0 failed. It has two
  halves:
  - **idempotence:** each builder, the shape corpus and 400 generated addresses are loaded, listed
    with handles and diffed against themselves, and any op FAILs with nein's predicted spelling
    beside nft's;
  - **convergence:** each builder and the corpus get a stray counter rule at the head and tail of a
    chain, are diffed toward the target, and get the ops applied in a second fresh namespace, where
    handles come back the same in load order. The result must diff as in sync.

  The generated IPv6 addresses favour the cases inet_ntop rewrites: ties between zero runs, a `::`
  written at the shorter run, single zero groups, dotted-quad tails, upper case, zero padding, and
  host bits under a prefix.
- `tests/nein.tcyr` **1,145 → 1,327**, in three new groups:
  - `diff_canonical`: 25 address spellings, each probed against nft. Every canonical rewrite next
    to its as-written form, which must not change. The counter / quota strip, including quoted text
    that spells a counter. A diff in sync in nft's spelling with a counted counter, one that differs
    (whose add op carries the body as written), and order still counting.
  - `validate_parseable_192`: `EXT_AUTH`, the quota byte bound.
  - `accessor_roundtrip`: every field of the rule, NAT, chain, set, map, table, flowtable, ct
    timeout, define, port spec, agent policy and engine structs reads back through its own accessor.
    This is the offset class of the v1.5.5 out-of-bounds write.

  The old `quota until 100 gbytes accept` assertion pinned text nft refuses. It now pins
  `quota until 102400 mbytes accept`.
- **Checked against broken code.** We made 33 mutants of the new code and 32 fail a suite. The 33rd
  is equivalent: it renders the written body eagerly, which changes speed, not results. The mutants
  include:
  - an inet_ntop tie broken the other way, no host-bit masking, a single zero group compressed, and
    no v4-mapped dotted quad;
  - quote tracking, the token start and the token end each removed from the strip;
  - each rewrite reverted, one at a time;
  - the gbytes rendering, the `EXT_AUTH` refusal and the quota bound reverted;
  - the comparison form ignored.

  Two of them first survived the unit suite. The quoted-strip tests never put a space inside the
  quotes, so the token-start rule alone protected them. The quota-usage token end had no test. Both
  have one now.
- **Downstream.** daimon, stiva and aegis each build against this tree (`CYRIUS_LOCAL=1`, confirmed
  by a 1.9.2-only string in each binary). Their nein-touching suites pass: daimon `mcp` 82, stiva
  667 + 902, aegis 533.
- Coverage floors: API test coverage **71% → 89%** (368/411). The 43 fns left are bridge, policy,
  netns, geoip and mesh accessors, the two fns that run nft (`nein_diff`, `diff_apply`) and
  `status_raw_ruleset`. Doc coverage stays at **19%** (80/411).

### Performance

Against the 1.9.1 baseline on the same machine (factor 0.970×), 59 of 59 benchmarks were compared
with 0 regressions. **A 1.9.2 baseline is recorded** in `docs/benchmarks/history.csv` (63 benchmarks,
2026-11-08T02:04:27Z), and the bench-regression gate passes against it: 63 of 63, 0 regressions.

| bench | 1.9.1 | 1.9.2 | |
|---|---|---|---|
| diff, 100 rules in sync, nein's spelling (A/B) | 205 µs | 236 µs | +15%: each target rule is rendered in nft's spelling, each live body scanned for counter state |
| diff, 100 rules in place, nft's spelling (A/B) | 383 µs, **200 ops** | 243 µs, **0 ops** | 1.9.1 rebuilt the chain, 1.9.2 finds it in sync |
| `diff_compute/100_plain` (new) | — | 238,742 ns | the first row, in the suite |
| `diff_compute/100_nft` (new) | — | 248,869 ns | the second: 10 counters with values, 10 `/32` addresses |
| `addr_canon/ipv6` (new) | — | 1,410 ns | `2001:db8:0:0:1:0:0:1/128` |
| `diff_strip_state` (new) | — | 870 ns | one counter with values and a comment |
| `mcp_dispatch_validate` | 2,941 ns | 3,095 ns | +5–12% normalized across runs: bote 3.8.15's request handling |

Notes on how these were measured:
- **The A/B rows.** One small harness of the two diff benches, built against 1.9.1's sources and
  1.9.2's, 5 rounds of 200 each.
- **The first version rendered every target rule twice**, once as written for the ops and once in
  nft's spelling for the comparison. That cost +70% in sync (205 → 350 µs). The diff now renders the
  written body only for a rule it adds, which brought it to +15%. The strip also copied every body,
  even with nothing to drop. It now scans first and copies only when it strips (1.29 → 0.87 µs on a
  body that does strip).
- **Three validators read 7–11% faster** (`validate_family`, `validate_identifier/short`,
  `validate_addr/ipv6`) with no change to their code. `validate.cyr` grew, and as in 1.9.1, layout
  moves single benchmarks.

### Documentation

- Threat model T-2: the diff's comparison, and why a wrong prediction can only cost a rebuild.
  Its residuals are a different nft's spellings, musl's inet_ntop, `match_raw` text, and
  dependency elision.
- Audit report: P-8 fixed. The two unloadable shapes the new test found are recorded and fixed. A
  third class is deferred: reject reasons nft refuses in some families (`icmpx` in ip / ip6 tables,
  `icmp` in ip6).
- Roadmap: P-8 removed. The `nft -j` item now rests on P-4 alone. New items: family-dependent rule
  validity, and the residual spellings the diff does not model. The bench-threshold item is still
  open, because CI's logs need authentication to read. Consumer adoption was stale and is now as the
  consumers' trees show it: all three on nein 1.9.1 / cyrius 6.7.18, daimon's gate migrated, and
  stiva's `/tmp` ruleset path replaced by a memfd in stiva.
- `traps.md`, two new traps: nft lists its own spelling (probe the listing, not the parser), and a
  test can pass a rule it never exercises (mutate it).
- `testing.md` (`diff_converge`, counts, the coverage section's figures, which were stale since 1.6.9),
  `dependencies.md`, `supply-chain-policy.md`, `SECURITY.md`, `overview.md`, `capability-map.md`,
  `mcp-host-integration.md`, README, CONTRIBUTING, CLAUDE.md, `doc-health.md`.

## [1.9.1] — 2026-11-04

**Hardening: what nein validates is now what nft can parse.** Two of the 2026-11-03 audit's deferred
LOWs (I-10, B-8), two defects of the same class found while fixing them, and four more found by an
independent review of this change before release. Each let a value through validation that nft
refuses, so the whole batch failed at apply. None was an injection: every one failed closed.
bote **3.8.0 → 3.8.9**. `pe_validate` is 4.2× faster at 100 agents and 7.5× at 1,000.
**1,145 unit** (was 993) assertions, a new integration test that has the installed nft judge nein's
validators, 3 new benchmarks.

No consumer contract changes. Configurations that validated before and now refuse are ones nft
always refused at apply: they now fail at validation, with the error at the call that made them.
One rendered-text change: interface names in flowtable `devices` and in ifname sets and maps are
quoted (see Changed).

### Security

- **Names nft cannot read are refused** (audit I-10, LOW). New public `validate_nft_name`:
  everything `validate_identifier` checks, plus a leading letter or `_` and no nft keyword. It is
  applied wherever a name is rendered bare:
  - table, chain, set, map, flowtable, ct timeout and define names;
  - jump, goto and map-jump targets;
  - set-lookup and `flow offload` references;
  - the live-command layer (`flush_table`, `delete_rule_live`, …);
  - diff ops;
  - the MCP tools' `table` / `chain` arguments.

  Keywords are case-sensitive: `FWD` is a name. Quoted positions keep keywords (`ct helper "ip"`,
  `counter name "log"`).
- **The keyword lists were probed, not transcribed.** Everything ran against `nft -c` 1.1.7, in an
  `unshare -rn` namespace:
  - 5,118 candidate words were each declared at twelve name positions, and every one nft refused
    was kept. The candidates came from nft(8), libnftables-json(5), the shipped example rulesets
    and JSON schema, and libnftables' own strings.
  - 160 keywords are refused at every name position (`fwd`, `log`, `counter`, `ip`, `bridge`, …).
    Four of them (`eq`, `xor`, `lshift`, `rshift`) came from the review; see below.
  - 28 more are refused only as a ct timeout's name, which nft reads in its ct scope (`state`,
    `zone`, `last`, …).
  - 16 more are refused only as the table name in `nft list table` (`rules`, `tables`, `count`, …).
    `list_table_with_handles` refuses them, and with it `find_rules_by_comment`.
  - `@ll` and `@nh` are raw payload bases, and `flow offload @last` reads a keyword.
  - Every lowercase name of 1 to 5 letters (12,356,549) and 12,582 wider candidates (each part of
    libnftables' symbol names, and each candidate's plural) were then checked in batches. With the
    lists above, nft takes every one.
- **Names starting with a digit or `-` are refused** (found probing for I-10, LOW). nft 1.1.7 reads
  `3f2a` and `1abc` as numbers and `-x` as an option, at every name position. `validate_identifier`
  took them. So an engine agent named by a hex container id composed the chain `3f2a_in`, and the
  batch failed.
- **Builders check what they compose** (audit B-8, LOW). Each name check reuses the build's own
  composition helper, so the check and the build cannot drift. A builder config that passes its own
  validation now builds a firewall that passes `firewall_validate`. Through 1.9.0 each check below
  passed in the builder and the firewall then failed:
  - `ap_validate`: chains `<id>_in` and `<id>_out`, and with outbound hosts the set `<id>_hosts`.
    An id of 61–64 bytes composed a name past `firewall_validate`'s 64-byte limit. Each port spec's
    protocol and port are held to what `firewall_validate` holds them to (found by the review:
    `ps_tcp(70000)` passed).
  - `bridge_config_validate`: `<prefix>_filter`, `<prefix>_nat` and `<prefix>_iso`.
  - `iso_validate`: the set `iso_<group>`.
  - `geoip_validate`: the table name itself, and `<name>_v6` when there are IPv6 CIDRs.
  - `mesh_validate` and `pe_validate`: the table name itself.
  - `policy_validate`: each rule's comment, `policy:<name> ingress from <peer>`, against
    `validate_comment`'s 128 bytes; a 64-byte name and a long IPv6 peer composed 130. Also each
    port's protocol and port (review).
- **An IPv6 address nft cannot parse is refused** (found by the new grammar test, LOW). nft's
  scanner has no rule for RFC 4291's six groups plus a dotted quad with no `::`
  (`1:2:3:4:5:6:1.2.3.4`), and `validate_addr` took it. Every compressed form with a dotted quad
  parses, and is still accepted. A differential run of 2,329 generated IPv6 spellings against nft
  1.1.7 disagreed on this form and no other, and agrees on all of them now.
- **Interface names are quoted where they render as values** (found by the review, LOW).
  Flowtable `devices` and ifname set elements and map keys rendered bare. There nft reads `vxlan`,
  `bridge`, `gre`, `ip` or `3eth` as a keyword or a number. Linux allows each of them as an
  interface name. `validate_iface` keeps quotes out, so quoting is safe.

### Changed

- **Rendered text: interface names as values are quoted.** This means flowtable devices
  (`devices = { "eth0", "eth1" }`) and ifname set elements and map keys. nft reads both forms as
  the same interface, and the live diff compares rules only, so nothing converges differently. A
  consumer that string-matches rendered output sees the quotes.
- **`pe_validate` parses each agent's address once** for its duplicate check (B-3), into one
  `alloc(alen * 16)`. Through 1.9.0 its inner loop re-parsed every later address for every agent.
  See Performance.
- **The MCP `nein_allow` / `nein_deny` / `nein_validate` tools** refuse a `table` or `chain` that
  is no nft name (`invalid 'table' name`).

### Changed — pins

bote-core **3.8.0 → 3.8.9**. nein builds its tool definitions only through bote's constructors, with
empty input schemas, so the ToolDef / PropertyDef growth across 3.8.x does not reach it. The handler
ABI and the minimum cyrius (6.7.13) are unchanged. What a host sees through nein's tools:
- since 3.8.6, a request that names any key twice, at any depth, is refused by bote's codec
  (`-32600`) before nein's own unique-key check runs;
- since 3.8.7, tool names follow the spec's rule, which nein's `nein_*` names meet;
- schemas are compiled at registration, and composition keywords are judged.

`bote-core.cyr` grows by about 3,700 lines. The lock moves by two lines (commit and bundle hash). It
was re-resolved from an empty `lib/` and is byte-identical on a second pass. Every other pin was
already its repo's latest release.

### Tests

- **Found in review, fixed before release.** An independent review of the change found:
  - four keywords missing from the list: `eq`, `xor`, `lshift` and `rshift`, which nft prints in
    its errors as `==`, `^`, `<<` and `>>`, so neither the word sources nor the error harvest
    could find them;
  - the `list table` scope;
  - bare interface names;
  - unchecked builder ports.

  Each was confirmed against nft and fixed. The grammar test now checks names exhaustively up to 3
  characters, and draws its list-scope candidates from nft's own errors, so the first two kinds of
  miss fail it by name.
- `tests/nein.tcyr` **993 → 1,145**, in three new groups and several extended ones:
  - `validate_nft_name`: each refusal class, near misses (`FWD`, `fwd2`, `_3f2a`, `ih`, `neq`), and
    every listed word. Each is checked to be its row's width, in strict order (so none is listed
    twice), an identifier, and refused. The counts pin the lists at 160, 28 and 16.
  - `nft_name_positions`: a keyword or digit-led name at every position `firewall_validate`
    walks, with a valid name beside each one. The quoted positions still take keywords. Each
    live command refuses before running nft, as do `list table` list-scope names, diff ops and the
    MCP argument check. Interface names render quoted, and addresses do not.
  - `builder_composed_names`: every builder at its limit and one byte past it, and out-of-range
    ports and protocols. A config that validates builds a firewall that validates.
  - `validate_addr` covers the dotted-quad rule, and `pe_validate` catches a duplicate that is the
    first and last of four agents.
- **`tests/integration/nft_grammar.tcyr`** (new) runs the installed nft inside `unshare -rn`, and
  SKIPs where it cannot, as `nft_load` does. Locally it reports 780 checks, 0 failed, 0 notes. It
  covers:
  - every listed keyword as a chain name;
  - the ct-scope words both as ct timeout names and as chain names;
  - every name of 1–3 characters from `[a-z0-9_-]` that nein takes, as chains in batches, with a
    refused batch bisected to the word;
  - every word nft lists in its own "expected any of" errors that nein takes, as a chain name;
  - list-scope candidates from nft's `list` / `reset` / `monitor` errors and their plurals, as
    real tables that are then listed;
  - near misses and the `@` references;
  - 400 IPv6 spellings generated the same way each run;
  - each builder's output at the B-8 limits, and quoted interface names, loaded.

  It FAILs when nein takes what nft refuses, naming the word, and NOTEs the reverse (an older nft
  has fewer keywords).
- `fuzz/validate.fcyr` now checks two relations, not only "no crash": `validate_nft_name` takes a
  subset of what `validate_identifier` takes, never with a leading digit or `-`; and
  `validate_addr` never takes a dotted quad without `::`.
- **Checked against broken code.** 27 hand-made mutants of the new code: 26 fail the unit suite,
  and the 27th is equivalent (a later early exit in the row scan, which changes speed, not the
  result). Among them:
  - the leading-digit rule removed;
  - the keyword check disabled;
  - a keyword row or the word `eq` dropped;
  - each builder's composed-name, port and protocol check removed;
  - the `@ll`, ct-scope and list-scope checks removed;
  - the IPv6 rule removed;
  - quoting removed;
  - the row stride off by one;
  - the dedupe buffer offsets wrong.

  The grammar test names `eq` when it is dropped and `rules` when it leaves the list-scope list.
  With keywords disabled it reports 243 failures, and with the IPv6 rule removed it reports 13; the
  fuzz driver fails too. A first version of one MCP assertion crashed (`streq` on 0) under the
  keyword mutant instead of failing, and now fails cleanly.
- Coverage floors: API test coverage **68% → 71%** (293/411). The live-command layer's refusals
  are now tested, and so is `iso_validate` directly. Doc coverage stays at **19%** (80/411).

### Performance

Against the 1.9.0 baseline, on the same machine (factor 1.023×), 56 of 56 benchmarks were compared
with 0 regressions. **A 1.9.1 baseline is recorded** in `docs/benchmarks/history.csv` (59
benchmarks, 2026-11-04T19:59:11Z), and the bench-regression gate passes against it: 59 of 59, factor
1.000×, 0 regressions.

| bench | 1.9.0 ns | 1.9.1 ns | |
|---|---|---|---|
| `pe_validate`, 100 agents (A/B) | 1,105,000 | 259,780 | **4.2× faster**, despite the new checks: each address is parsed once |
| `pe_validate`, 1,000 agents (A/B) | 112,118,000 | 15,008,000 | **7.5× faster** |
| `pe_validate_100_agents` (new) | — | 281,233 | the bench suite's 100-agent engine |
| `validate_nft_name/miss` (new) | — | 131 | `input`, a miss through the longest rows; `validate_identifier/short` is 39 |
| `validate_nft_name/keyword` (new) | — | 116 | `ipsec`, the last word of its row |
| `firewall_validate` | 1,888 | 2,311 | +19% (normalized): three names, each looked up as a keyword |
| `flowtable_render` | 1,044 | 1,261 | +19%: the device names are quoted (four more appends) |
| `mcp_dispatch_validate` | 2,737 | 2,941 | +5.6%: `table` / `chain` as nft names, and bote 3.8.9's request checks |
| `engine_100_agents_validate` | 673,310 | 692,434 | +1.0% |

Notes on how these were measured:
- **The A/B rows.** `pe_validate` had no benchmark in 1.9.0, so the `(A/B)` rows come from one
  small harness, built against 1.9.0's sources and 1.9.1's, with 100 and 1,000 agents of one port
  each.
- **The keyword lookup was first written as a scan** of a space-separated row per first letter,
  and measured at 416 ns. That made `firewall_validate` +40% and `mcp_dispatch_validate` +19%.
  Rows of fixed-width words in alphabetical order step word to word and stop early. That brought
  it to 131 ns.
- **`validate_ct_state` reads 85 → 124 ns and its code did not change.** The cause is data layout.
  1.9.1's keyword rows move where its `"new"` / `"established"` literals land. In a harness of
  only `error.cyr` + `validate.cyr`, a dummy 1- or 3-byte string literal placed before it, with no
  logic change, gives 88–91 ns; one of 7 bytes or more gives 124–128. Padding code instead does
  nothing.
- **`firewall_1000_rules_validate` reads −4%** (311,738 → 298,691, also layout). Its rules carry
  no names.

### Documentation

- Threat model T-1: the validator table gains `validate_nft_name` and the strict `validate_addr`.
  It adds "validated must mean parseable", and the residual risk of a keyword list probed from one
  nft release. T-5: `pe_validate`'s parse-once fix, with measured numbers.
- `SECURITY.md`: the injection bullet names the nft-grammar checks; bote 3.8.9. Its own refresh
  line, which still read 2026-08-21 / v1.6.5, is corrected.
- Audit report: I-10 and B-8 fixed, and the six findings made while fixing them and in review are
  recorded.
- Roadmap: I-10 and B-8 removed. The named-objects item is corrected: `counter name "x"` resolves
  when the table already holds the object, so retiring the verdict would break a consumer. New
  items: netns's unvalidated composed comments (they need a new `nsf_validate`, so a minor), and
  re-probing the keyword lists on each nft release.
- `traps.md`, two new traps: injection-safe is not parseable (probe the parser); a validator can be
  quadratic in the work it repeats.
- `testing.md`, `mcp-host-integration.md` (arguments: bote's own duplicate-key refusal,
  `table` / `chain` as nft names), `dependencies.md`, `supply-chain-policy.md`, `overview.md`,
  `capability-map.md`, README, CONTRIBUTING, CLAUDE.md, `doc-health.md`.

## [1.9.0] — 2026-11-03

**The consumer-contract minor: the three MEDIUMs the 2026-11-03 audit deferred to 1.9.0, and two
of its LOWs.** Signed rulesets can be bound against replay (v2 envelope); the MCP host gate has a
contract that a `Result`, a stray `1` or a second registration cannot subvert, and the tools say
which of them read the live firewall; an apply whose fate cannot be learned says so; GeoIP sees
forwarded traffic. bote **3.7.6 → 3.8.0**. **993 unit** (was 870) + **41 integration** (was 18)
assertions, a new fuzz driver with a uniqueness oracle, 8 new benchmarks. An independent review of
the change before release found a parser defect and a test gap, both fixed here (see Tests).

⚠ **Breaking for MCP hosts and GeoIP consumers.** Read "Breaking" before upgrading. Every break
fails closed: an unmigrated host gate denies every nein tool; it never permits more than before.

### Breaking

- **The gate permits only on `NEIN_GATE_PERMIT`** (audit M-2). Through 1.8.2 a gate permitted by
  returning `1`; now `1`, `0`, `-1`, any `Result` and any pointer deny. nein calls the gate through
  `fncall2`, which truncates a `Result` to its tag, so a gate returning `Err` (tag 1) **permitted**.
  `NEIN_GATE_PERMIT` is `0x4E45494E2D4F4B21`, above the x86_64 / aarch64 user-space range, so no
  bool, tag, error code or pointer equals it. **Migration:** `return 1;` → `return NEIN_GATE_PERMIT;`.
- **No gate, offline only** (M-3). Until a host installs a gate, only `nein_validate` runs; the other
  five answer `access denied: no host gate installed …`. Through 1.8.2 an ungated
  `nein_tools_register` ran all six — `nein_allow` / `nein_deny` included — for any caller that
  reached the transport. **Migration:** a host that relied on ungated live tools installs a gate.
- **One gate per process, installed once** (M-2). `nein_mcp_set_gate` now returns `0` when the gate
  is installed (or was already this gate) and `1` when refused — a different gate, or `0` to clear —
  and the installed gate stays. `nein_tools_register_gated` under a refused gate mounts nothing and
  returns `nein_tool_count()`. Through 1.8.2 each call replaced the gate for every dispatcher already
  serving, and `nein_mcp_set_gate(0)` removed it. A gate per registration, which the audit sketched,
  cannot be expressed: the handler ABI `(args, claims)` carries no registration, so tools mounted by
  plain `nein_tools_register` run under whatever gate the process installs (it logs a warning when
  none is installed yet). **Migration:** install once at startup and check the result.
- **GeoIP hooks prerouting by default** (B-9, part). The `input` default saw only packets addressed
  to the host; forwarded and DNAT'd container traffic (stiva's port maps) never met the block. The
  chain is `type filter hook prerouting priority -10` — after conntrack and DNAT, neither of which
  rewrites the source it matches. **Migration:** `geoip_set_hook(bl, HOOK_INPUT)` for the old scope.
- **`NEIN_ERR_OUTCOME_UNKNOWN` (14)** replaces `NEIN_ERR_NFT_FAILED` for an apply whose fate nein
  cannot learn (S-8): the child was reaped elsewhere (SIGCHLD set to `SIG_IGN`, a host reaper won),
  killed at the 60 s deadline, or died on a signal. nft commits a batch whole or not at all, but
  which is unknown, and a caller that retried an additive apply on `NFT_FAILED` duplicated its rules.
  Reads (`nft list`) in the same cases stay `NFT_FAILED`. **Migration:** on this code, re-diff
  before acting again. `nein_allow` / `nein_deny` say "apply outcome unknown … check with nein_list".

### Added — replay-bound signed rulesets (v2)

A v1 envelope verifies forever, wherever it is presented: an older "accept 22" outlives a newer
"drop 22", and one host's ruleset applies on another (MEDIUM since 2026-08-21). v2 signs, with the
body, a sequence number, an expiry and a scope:

- `sign_ruleset_v2(fw, sk, keyid, scope, seq, not_after)` / `sign_ruleset_body_v2(body, …)` — `scope`
  1–64 of `[A-Za-z0-9._:-]` (a host or a `role:` label), `seq` ≥ 1, `not_after` a unix second or `0`.
- `verify_ruleset_v2(signed, pk, scope, min_seq, now)` → `Ok(seq)`; `verify_ruleset_v2_hex`.
- `apply_signed_ruleset_v2(signed, pk, scope, min_seq, now)` → `Ok(seq)` once applied (verifies and
  applies one private copy); `apply_signed_ruleset_v2_hex`.
- `parse_signed_ruleset_v2`, and `signed_version` / `signed_scope` / `signed_seq` /
  `signed_not_after` on the record both versions now share (72 bytes; v1 records read 1 / 0 / 0 / 0).
- Errors, returned only after the signature verifies: `NEIN_ERR_SIG_SCOPE` (15), `NEIN_ERR_SIG_STALE`
  (16, `seq < min_seq` — a replay or rollback), `NEIN_ERR_SIG_EXPIRED` (17).

The signed message is `"nein-sig-v2\0" ‖ seq u64be ‖ not_after u64be ‖ u32be len ‖ scope ‖ u32be len
‖ keyid ‖ body`: every field before the body has a fixed or prefixed length, so the encoding is
injective. The headers are in clear and the verifier rebuilds the message from them; the parser is
strict (each header once, in order, nothing after END but one newline, no NUL in a header, hex in
lowercase) and checks the digest, so a host reading the headers itself reads what nein verified. nein stays stateless: the caller keeps the
last applied seq per (key, scope), passes `min_seq` = that + 1 (or that, to re-apply the current one
at boot), and records the returned seq only after `Ok` — raising it on `OUTCOME_UNKNOWN` to the seq
`verify_ruleset_v2` returns for those bytes, never one parsed without verification (a rewritten
`nein-sig-seq: 9223372036854775807` would freeze every later envelope out as stale). A v1
envelope is `NEIN_ERR_SIG_VERSION` to the v2 functions and vice versa; **a host that adopts v2 must
stop calling the v1 functions**, whose removal is planned for 2.0.

### Added — MCP tool classes

- `nein_tool_class(i)` → `NEIN_TOOL_OFFLINE` (`nein_validate`), `NEIN_TOOL_READS_LIVE` (`nein_status`
  / `nein_list` / `nein_diff`: `nft -a list ruleset` as root, live state returned), or
  `NEIN_TOOL_MUTATES` (`nein_allow` / `nein_deny`); `0` past the table.
- `nein_tool_index(name)` → the table index, or `-1` (NULL, or not a nein tool) — what a gate needs,
  and what `nein_mcp_dispatch` now routes by.
- Profile `firewall_read` on the live readers, beside `firewall` (still on all six) and
  `firewall_admin` (the mutating pair). Profiles filter `tools/list`; access is the gate's.
- `nein_tool_read_only` / `nein_tool_admin` are unchanged, and `read_only` still means "does not
  change the firewall" — not "safe to expose". Gate on the class.

### Security

- **v1 parsing refuses a body containing NUL.** Every v2 signed message holds a NUL (the tag), and
  v1 signing has refused NUL since 1.8.2, so this closes the one cross-version path: a v2 signature
  presented as a v1 signature over a "body" equal to the v2 message. The unit test proves the
  signature does verify over that message, and that v1 now refuses it.
- The M-2 / M-3 / S-8 / B-9 changes above. **Every MEDIUM-or-higher finding of the 2026-11-03
  audit is now fixed**; the audit report carries the status.

### Changed — pins

bote-core **3.7.6 → 3.8.0** (tool output schemas, result judging, cancellation on every transport;
`ToolDef` grows 80 → 104 B, which nein builds only through bote's constructors; the handler ABI and
minimum cyrius 6.7.13 are unchanged). Its core sidecar adds the `sys` leaf, already in nein's
resolved tree and accepted by the supply-chain gate. The lock moves by two lines, re-resolved from an
empty `lib/` and byte-identical on a second pass.

### Tests

- **Found in review, fixed before release.** An independent review of the 1.9.0 change found:
  - the v2 parser accepted a **NUL inside a header line**: every later check read the value as a C
    string, so `nein-sig-scope: web-01.dc1\0.evil.example` (or a keyid carrying a smuggled
    `-----BEGIN NFT RULESET-----…` after a NUL) verified, with bytes nein never signed visible to any
    other reader of the envelope. Refused now, and uppercase hex with it (a second spelling of one
    signature);
  - **no test showed the v2 signature covers the body** — the digest check caught every body edit
    first, and a mutant that left the body out of the signed message passed all 987 tests. A body
    edit with the digest rewritten to match is now `BAD_SIGNATURE`;
  - the fuzz driver could not insert a NUL or write uppercase hex, so its uniqueness oracle could not
    see either. It now does both, and fails against each mutant (and against the `\r` one);
  - gate tests matched "access denied", which the no-gate denial also contains; they now match the
    gate's own message, and the bundle smoke test proves the gate is consulted and survives a clear.
- `tests/nein.tcyr` **870 → 993**: `sign_v2` (round trip; scope / stale / expiry bounds at their
  edges; each clear header rewritten breaks the signature; duplicate, reordered and trailing lines
  refused; downgrade both ways; the cross-version case; sign- and verify-side argument refusals;
  `_sign_parse_u63` at `2^63-1` and past it; apply blocked before nft, `Ok(seq)` through a stand-in
  nft, `OUTCOME_UNKNOWN` with SIGCHLD ignored), the no-gate default, refuse-replace / refuse-clear,
  a 1.8-style gate, a `Result` gate and a pointer gate all denying, classes and profiles, GeoIP's
  default hook.
- **`tests/integration/apply_outcome.tcyr`** (14, new): nft stood in by `/bin/sh` scripts — signal
  death, deadline kill (deadline shortened to 300 ms), SIGCHLD ignored, nonzero exit, missing binary
  — apply against read. No root or nft needed; runs on CI.
- `mcp_consume_smoke` 10 → 19: the 1.9.0 surface through `dist/nein-mcp.cyr`.
- **`fuzz/sign_v2_parse.fcyr`** (new, 7th driver): 20,000 mutations of envelopes signed with a fixed
  key, biased to line boundaries, NUL insertion and uppercase hex among them. Oracles: record well-formed; **uniqueness** (an input that verifies
  is its seed, or the seed without its final newline); **cross-version** (no mutation verifies as
  v1). Checked against a mutant parser that strips a trailing `\r` from header values: the first
  version of the driver let it through (no lone `\r` in its alphabet), the shipped one fails it.
  Clean under `--bounds` and `--poison=ab`. Three hand-made parser mutants (strip a trailing `\r`,
  allow a header NUL, allow uppercase hex) each fail it.
- `nft_load` loads the prerouting GeoIP ruleset in real nft 1.1.7.
- Coverage floors raised: API test coverage **65% → 68%** (281/410, every 1.9.0 fn called), doc
  coverage **17% → 19%** (79/410).

### Performance

Against the 1.8.2 baseline, same machine (factor 1.001×): 48 of 48 compared, 0 regressions. The new
benchmarks, as recorded in the 1.9.0 baseline:

| bench | ns | |
|---|---|---|
| `sign_v1` / `sign_v2` | 1,850,000 / 1,889,000 | v2 +2.1% |
| `verify_v1` / `verify_v2` | 5,492,000 / 5,541,000 | v2 +0.9%: the binding costs a body copy and one more SHA-256 (the digest check) next to Ed25519 |
| `verify_v2_1000_rules` | 8,631,000 | |
| `parse_v2` | 7,571 | strict header walk + digest |
| `mcp_gate_check` | 10 | |
| `mcp_dispatch_validate` | 2,737 | |

`firewall_1000_rules_validate` reads +24% (249 → ~310 µs) and is **not** a change in nein: its
sources are byte-identical to 1.8.2, the 1.8.2 bench file measures 258 µs against the 1.9.0 sources,
and bisecting the bench file's new includes moves it between 263 and 305 µs — code layout in the
bench binary. Recorded in `docs/development/traps.md`. **A 1.9.0 baseline is recorded** in
`docs/benchmarks/history.csv` (56 benchmarks, 2026-11-03T19:01:09Z), and the bench-regression gate
passes against it: 56 of 56, factor 0.999×, 0 regressions.

### Documentation

- `docs/guides/mcp-host-integration.md`: the 1.9.0 gate contract, the class table, an example gate,
  "Migrating a 1.8 gate", and v2 signing with the verifier's seq bookkeeping.
- Threat model: T-9 gains v2 and its residual (the floor is the caller's; v1 is unbound; `now` is the
  caller's clock); T-10 rewritten for the contract; T-4's S-8 residual now names the error code.
- `SECURITY.md` (1.9.x supported; T-9 / T-10 properties; bote 3.8.0), `capability-map.md`,
  `dependencies.md`, `supply-chain-policy.md`, `testing.md`, `traps.md` (three new: `fncall2` reads a
  `Result` as its tag; a fuzzer only finds what its alphabet can spell; layout moves a benchmark),
  the audit report's status, the roadmap (1.9.0 removed; daimon's and aegis's migrations; v1 signing
  retired in 2.0), README, CONTRIBUTING, CLAUDE.md.

## [1.8.2] — 2026-11-03

**The P(-1) audit after three toolchain moves: 4 HIGH, 18 MEDIUM and 28 LOW found; every HIGH,
16 MEDIUM and 23 LOW fixed.** Five independent reviewers, one per area; every MEDIUM-or-higher
finding re-verified here against real nftables 1.1.7 in an unprivileged user + network namespace —
nein's own rendered rulesets applied, live traffic through a bridge / LAN / external topology, the
reviewers' proofs of concept re-run against 1.8.1 and 1.8.2. Full report:
[`docs/audit/2026-11-03-audit.md`](docs/audit/2026-11-03-audit.md). **870 unit** (was 762) + 18
integration assertions, a new load test that has real nft parse every builder's output, 6 fuzz
drivers (new: the live-rule parser, strict oracles, clean under `--bounds` and `--poison`).

⚠ **Rendered rulesets change, and validation is stricter.** Every change below fixes a defect, but a
consumer that diffs nein's output, or passes inputs nein used to accept, will see it. Read
"Changed — what consumers will see" before upgrading.

### Security — HIGH

- **`nein_diff` deleted other tenants' rules** (P-1). Every chain on *either* side was reconciled,
  so any live chain the target did not declare was "out of sync" and emptied. Verified: with nein's
  `inet filter` fully in sync, docker's `ip nat POSTROUTING` masquerade was deleted (exit 0). stiva,
  aegis, daimon, docker, libvirt and kube-proxy on one host would each have wiped the others'.
  Latent since 1.5.0, live since the 1.6.9 `-a` fix. Only the chains the target declares are
  reconciled now (an empty target chain still counts).
- **Rules beginning `counter`, `limit`, `quota`, `ct helper`, … vanished from the parse** (P-2) — a
  regression from the 1.6.9 H-4 fix. Such a rule (nein renders `counter …` itself) opened a phantom
  block, so it and every later rule in its chain were invisible: `nein_diff` appended the target on
  every run, defeating the 1.6.10 ordering fix, and `status()` counted 1 rule of 5. A line now opens
  a block only where nft can print one.
- **Container port publishing captured routed traffic to every destination** (B-1). `tcp dport 80
  dnat to …` had no destination scope. Verified live: a LAN client fetching an external site got the
  container; other containers' outbound port-80 traffic broke; the container was also reachable
  directly with no DNAT. Every DNAT is now `fib daddr type local …` (Docker's `addrtype LOCAL`), and
  the forward accept requires `ct status dnat`. Re-verified live on six paths.
- **The policy engine's loopback accept let any agent reach any other** (B-2). `iif "lo" accept` in
  every agent chain accepted all agent-to-agent traffic. Verified live: svc-b reached svc-a:22 though
  svc-a allows only 8080. The accept now names the agent's own address.

### Security — MEDIUM

| | Defect | Fix |
|---|---|---|
| I-1 | A map key `22 : accept, 23` injected its own entries and verdicts (applied by nft). | Elements and keys are validated by the set's key type. |
| I-2 | Set-lookup selector free-form: `ip saddr !=` inverted an allowlist. | A closed set of selectors. |
| I-3 | Unknown enums rendered permissive defaults: policy → `accept`, hook → `input`, match → nothing. `cfg_parse_policy("DROP")` (wrong case) applied an open input chain. | Every enum and range validated; unknown cases render a token nft refuses. |
| I-4 | A shifted port range sent every connection to the first port (packet-verified: 8000/8005/8010 all → 9000). | An explicit `tcp dport map`; an unshifted range keeps each port. |
| I-5 / S-7 | `firewall_render` never validates, and the netns header and README told consumers to hand it to agnodrm / `nft -f`. | New `firewall_render_checked`; docs corrected. |
| S-1 | The nft child called `alloc()` between fork and execve — a threaded host could deadlock it. | See "apply path" below. |
| S-2 | Pipes not close-on-exec: concurrent forks held nft's stdin; host fds leaked into nft. | 〃 |
| S-3 | A host killed mid-write left nft a prefix, committed atomically: a diff rebuild's deletes, no adds. | 〃 |
| B-3 | Any CIDR as an agent address; the alphabetically first overlapping agent decided (live-verified). | One host per agent, one agent per address (compared as canonical bytes). |
| B-4 | The mesh rendered `redirect to :15001 accept`; nft refuses it, so the mesh never loaded. | New `verdict_none()`. |
| B-5 | Isolation groups did nothing on one bridge without br_netfilter (live-verified). | Also enforced in a `table bridge` forward chain. |
| B-6 | Policy `target` and `default_action` were never rendered; DENY rendered like ALLOW. | An address target is matched; DENY adds a scoped drop. |
| M-1 | MCP `port` via `atoi` on the raw token: `18446744073709551638` → 22 (applied, reported success); duplicate keys read first-wins. | Strict port; arguments must be one object with plain, unique keys. |
| P-3 | Chain comments and anonymous chains became handle-0 phantoms; `nein_diff` returned Ok on a chain it could not converge. | Parsed; `Err(NEIN_ERR_PARSE)` and nothing applied. |
| P-4 | Quoted text and names trusted verbatim: newline / quote smuggling, a spaced table name folded into `filter`. | Unbalanced listings refused; handle must end the line; exact headers, validated names. |
| P-5 | Names in diff ops never validated: a hostile live chain name produced an op that deleted nein's table. | Every op name validated. |

**Deferred to 1.9.0 by decision** (contract changes made with the consumers): replay binding on
signed rulesets (with aegis), the MCP host-gate contract (M-2 — a `Result`-returning gate reads `Err`
as permit; documented in the host guide) and a "reads the live firewall" tool class (M-3), both with
daimon. See the roadmap.

### Changed — the apply path stages everything in memfds (S-1 to S-6, S-9, S-10)

The ruleset is written to a close-on-exec memfd **before** the fork; nft's stdout goes to
`/dev/null` and its stderr to a second memfd; the child allocates nothing, resets the signal state
it would inherit (an ignored SIGPIPE, a blocked mask), dies with the host, and closes every other
descriptor; the parent waits on a pidfd with a **60 s deadline** and kills a wedged nft. No pipe
remains, so the threaded-host deadlock, the inherited-write-end stall, the truncated commit and the
1.6.x pipe-ordering deadlock (the last open 2026-08-21 MEDIUM) cannot happen. A ruleset containing a
NUL is refused (nft applied the prefix and exited 0). nft's stderr is now logged on failure. The
capture path (`status`, `nein_list`, `nein_diff`) reads nft's output after it exits, so EINTR can no
longer truncate it. `nein_set_nft_path` copies its argument. Re-verified with the reviewer's
proofs of concept: the stderr-first and threaded-allocator cases hung 25 s on 1.8.1 and complete in
16 ms / 300 applies in 561 ms on 1.8.2. `--agnos` builds without the `sys_dup2` warning.

### Changed — what consumers will see in rendered rulesets

| Before | After | Why |
|---|---|---|
| `tcp dport 80 dnat to A:80` | `fib daddr type local tcp dport 80 dnat ip to A:80` | B-1; inet tables need the family |
| `… dnat to A:9000-9010` (shifted range) | `… dnat ip to A : tcp dport map { 8000 : 9000, … }` | I-4 |
| `ip daddr C tcp dport 80 accept` (port-map forward) | `ip daddr C ct status dnat tcp dport 80 accept` | B-1 |
| `ip saddr S snat to T` / `ip saddr S oif "x" masquerade` | `ip saddr S snat ip to T` / `… oifname "x" masquerade` (`ip6` for IPv6) | I-7 |
| `iif "x"` / `oif "x"` | `iifname "x"` / `oifname "x"` | I-7: no load-time ifindex |
| `icmp accept`, `tcp log …` (protocol, no port) | `meta l4proto icmp accept` | I-7: was an nft syntax error |
| `dport 53 accept` (port, no protocol) | `th dport 53 accept` | I-7 |
| `define $lan = …` | `define lan = …` | I-6: was an nft syntax error |
| — (isolation groups set) | an extra `table bridge <prefix>_iso` | B-5 |
| `iif "lo" accept` (engine agent) | `iifname "lo" ip saddr <agent> accept` | B-2 |
| `tcp dport 8090 ip saddr S accept` (policy) | `ip daddr T ip saddr S tcp dport 8090 accept` + `ip daddr T drop` for DENY | B-6 |
| `… redirect to :15001 accept` (mesh) | `… redirect to :15001` | B-4 |
| `ip saddr <IPv6>` | `ip6 saddr <IPv6>` (`deny_source`, `allow_service`, engine, netns, bridge) | nft read it as a hostname |

### Changed — validation refuses more

- **Addresses must parse** as IPv4 or IPv6 with an in-range prefix (I-9). `validate_addr` checked only
  the character set, so a hex-only DNS name (`dead1.cafe`) passed and nft resolved it at apply.
- **An address must match its match's family** (`ip saddr` IPv4, `ip6 saddr` IPv6).
- **Set elements and map keys** are one value of the key type (an address, range or CIDR; a port,
  range or service name; a protocol; an interface).
- **Enums and numbers** are range-checked in `rule_validate`, `nat_validate`, `firewall_validate`
  (chain header, table family): ports, marks, limit rate and burst (> 0, as nft requires), frag-off,
  ICMP code, VLAN, DSCP, priorities, quota, `log level` with `group` (mutually exclusive in nft).
- **Engine**: an agent address is one host; two agents may not share one; outbound hosts share the
  agent's family. **Policy**: the target is an address, a label or `any`. **GeoIP**: the hook must see
  inbound traffic. **Bridge**: port-mapping ports and protocol.
- **MCP arguments**: one JSON object, plainly spelled unique keys, `port` a plain integer 1–65535.
- Every validator and `cfg_parse_*` returns an error on a NULL pointer (they crashed).

### Changed — MCP tool registration is one bote call

`nein_tools_register` / `nein_tools_register_gated` register each tool with bote's
`dispatcher_register_tool`: definition and handler under one write lock, `bote/tool/registered`
published (bote 3.7.2+ listen streams now hear of nein's tools), and a refusal logged with bote's
reason. They return the number of tools refused — 0 when all six registered (always 0 through
1.8.1, which also bound a refused tool's handler).

### Changed — signing

`sign_ruleset_body` checks `ed25519_sign`'s result (a key whose public half does not match its seed
used to produce an Ok envelope with a zeroed signature that could never verify — and the test suite
was signing with exactly such a key) and refuses a body containing NUL. `apply_signed_ruleset`
verifies and applies one private copy of the envelope (M-6). NULL arguments fail closed.

### Added

- `firewall_render_checked(fw)` — validate, then render: `Ok(Str)` or the validation `Err`. Use it
  for any ruleset text that does not go through `apply_firewall`.
- `verdict_none()` / `VERDICT_NONE` — a rule whose last statement is terminal (a `redirect`).
- `chain_header_validate(c)` — a base chain's type, hook, policy and priority are in range.
- `fuzz/diff_parse_live.fcyr`, `tests/integration/nft_load.tcyr` (see the top). The load test found
  two more defects on its first run (`ip saddr <IPv6>`; the engine's IPv4-only host set).

### Changed — pins

bote-core **3.7.5 → 3.7.6** (progress notifications and four transport fixes; nothing nein calls
changed). The lock moves by two lines.

### Documentation

- `docs/development/roadmap.md` rewritten forward-looking only: completed items removed, open work
  organised into 1.9.0 / 1.9.x / 2.0.0 and post-2.x. Its "traps" moved to the new
  `docs/development/traps.md`, with one more: a test that asserts the output can enshrine the bug.
- `README.md`, `CONTRIBUTING.md`, `docs/guides/testing.md`: `cyrius tests` was removed in cyrius
  6.7.12 — use `cyrius test tests`. CONTRIBUTING's install recipe (a 6.5.33 tarball laid out by
  hand, refused since 6.7.7) is now CI's installer keyed on the pin.
- `docs/guides/mcp-host-integration.md`: the registration return value, both gate hazards (M-2),
  what "read-only" does and does not mean (M-3), and the argument rules.
- The netns header and the README examples use `firewall_render_checked`; the threat model's pin and
  the `[lib.mcp]` manifest comment are current.
- The API test-coverage floor is raised 64% → **65%** (262/397), the ratchet working as intended.

### Performance

Single-run figures against the last committed baseline (1.6.10), ns unless marked. **Every increase
is output or checking the repairs added — none is the same work done slower:**

| bench | 1.6.10 | 1.8.2 | | cause |
|---|---|---|---|---|
| `nat_range_render` | 915 | **4,942** | +440% | the 10-entry port map I-4 requires (the old output was wrong) |
| `policy_to_rules` | 977 | **2,149** | +120% | target match + scoped default-deny rule (B-6) |
| `bridge_render` | 28.4 µs | 45.4 µs | +60% | DNAT scope, `ct status dnat`, isolation table (B-1, B-5) |
| `bridge_large_render` | 266 µs | 363 µs | +36% | 〃 |
| `rule_render/service` | 1,052 | 1,287 | +22% | protocol / port context (I-7) |
| `nat_dnat_render` | 834 | 1,005 | +20% | `fib daddr type local`, family keyword |
| `rule_validate/complex` | 761 | 890 | +17% | strict address parsing, range checks (I-3, I-9) |
| `validate_identifier/short` | 62 | 37 | −40% | |

**A 1.8.2 baseline is recorded** in `docs/benchmarks/history.csv` (48 benchmarks, commit
`0e86152`), so the bench-regression gate compares against this release from now on. The first two
rows above exceed the 90% threshold against 1.6.10 and are the deliberate cost of correct output. No
baseline was recorded at 1.7.1, 1.8.0 or 1.8.1 — the comparison above spans all four releases.

### Fixed — the bench gate failed CI on a machine difference

With that baseline recorded on the release machine, CI failed: the GitHub runner measured **every**
benchmark 1.23×–1.82× slower than its baseline (median 1.43×), and
`geoip_10_countries_to_firewall` at +81.4% tripped the 80% threshold. Nothing had regressed; the
runner is slower. The roadmap had recorded this cross-machine offset since 1.6.8 (then 21–58%), and
the 90% / 80% thresholds were a stopgap that only held while the offset happened to fit inside them.

`scripts/bench-regression.sh` now computes the run's **machine factor** — the median
current/baseline ratio across all benchmarks — and judges each benchmark against `baseline × factor`,
with the same thresholds and floors. A uniform machine shift cancels; one benchmark that doubled
still stands out by about 2× the factor. What a median cannot see is a regression that hits most
benchmarks at once, so the factor is printed on every run and a factor above **2.0×** fails the gate
outright (override: `BENCH_MAX_MACHINE_FACTOR`). The table shows both the raw and the normalized
delta.

Verified on fixed inputs, old gate against new — the failing CI run replayed exactly: old **fails**
(geoip +81.4%), new **passes** (factor 1.43×, worst +27%); that run with one benchmark doubled on
top: new fails on that benchmark only (+94%), where the old also failed geoip; a single sub-µs
benchmark at +95%: caught (+108.5%); a uniform 2.3× slowdown: caught by the factor limit; a missing
benchmark: still fails; a same-machine run: passes at factor 1.0. Locally against the real suite:
factor 1.001×, 48 of 48, 0 regressions.

## [1.8.1] — 2026-11-02

**cyrius 6.7.9 → 6.7.18, every dep at its latest release, and three CI gates that were reporting
green over input they never examined.** No nein source change. **754 unit + 18 integration
assertions** pass, 5/5 fuzz harnesses pass, host / `--aarch64` / `--agnos` builds clean with no
warning at all on the host build, every CI gate green locally. 394 public fns, API snapshot
unchanged.

### Fixed — the bench-regression gate never compared any benchmark at or above 1 µs

`scripts/bench-regression.sh` parsed results with `([0-9]+)(ns|us|ms) avg`, whole numbers only,
while `cyrius bench` prints fractional µs and ms (`1.028us`, `1.270ms`). Every benchmark at or above
1 µs fell out of the current-run map, and the comparison loop walked that map, so they were dropped
without a word: **27 of 48 benchmarks, including every large-ruleset one, were never gated.**
"0 regressions" meant "0 regressions among the 21 sub-µs benchmarks".

- **Fractional values parse**, normalized to whole ns by rounding, the same normalization
  `scripts/bench-track.sh` already applied when recording baselines. The baselines were always
  sound; only the gate was blind.
- **A baseline benchmark missing from the run now fails the gate** (`**MISSING**`). This is the
  part that matters beyond today: the next output-format change cannot shrink the gate silently.
  Retiring a benchmark on purpose means recording a new baseline or acking the commit.
- **The baseline is the latest recorded one**, every row with the newest timestamp, not "last row
  per name across all history". Today the two are identical (no benchmark has been retired), but
  with the missing check the old rule would have failed forever on any bench ever removed.
- The summary line now states its own coverage: `48 checked of 48 in the baseline, 0 new,
  0 missing, 0 regressions`.

**Injection-verified**, old gate against new on identical recorded output:

| input | old gate | new gate |
|---|---|---|
| a real 1.8.0 run | pass, "22 checked" | pass, **48 of 48** checked |
| `firewall_1000_rules_render` 1.21 ms → **3.0 ms** (+148%) | **pass** | fail, `**FAIL**` |
| `firewall_1000_rules_render` line removed | **pass** | fail, `**MISSING**` |

The old gate passed a 2.5× slowdown of the largest benchmark. The header comment's claim that
`cyrius bench` "rounds avg to whole µs" was the root of it, and is corrected.

### Fixed — the supply-chain gate could not see a stdlib family directory

`scripts/supply-chain.sh` check 8 (no undeclared module in the resolved tree) globbed
`lib/*.cyr`, top level only. This release's toolchain brings the `lib/unicode/` family (seven files,
via `bayan`), and the gate named only `math`: **the family was invisible to it.** The walk now
recurses, and a family directory counts as one module named for the directory, the way cyrius names
a family in a `.deps` sidecar. Injection-verified: an unknown `lib/zzfam/x.cyr` fails the gate.

### Fixed — CI's dist-staleness step skipped the `.deps` sidecars

The per-push "Verify dist bundle is in sync" step diffed `dist/nein.cyr` and `dist/nein-mcp.cyr`
but not `dist/nein.deps` / `dist/nein-mcp.deps`. `release.yml` has gated all four since 1.6.5, so a
stale sidecar could sit on `main` until a tag was cut. A stale sidecar breaks a consumer's
`cyrius deps` as hard as a stale bundle. The CI step now checks all four. Injection-verified in a
scratch clone: with a stale `dist/nein.deps` committed, the new step fails and the old one passes.

### Changed — pins: every dep at its newest release

| dep | was | now | pinned to cyrius | | dep | was | now | pinned to cyrius |
|---|---|---|---|---|---|---|---|---|
| cyrius | 6.7.9 | **6.7.18** | | | sigil | 3.13.11 | **3.13.15** | 6.7.9 |
| bote-core | 3.4.10 | **3.7.5** | 6.7.18 | | patra | 1.16.0 | **1.16.6** | 6.7.10 |
| libro | 2.11.0 | **2.11.3** | 6.7.18 | | majra | 2.12.0 | **2.13.0** | 6.7.18 |

For the first time every rule `dependencies.md` states agrees. Each pin is its repo's newest
release (bote 3.7.6 is in progress, untagged). bote 3.7.5 pins exactly libro 2.11.3 + majra 2.13.0.
libro 2.11.3 pins exactly the sigil 3.13.15 / patra 1.16.6 that the 6.7.18 snapshot folds, so the
root pin no longer overrides libro's choice. `lib/sigil.cyr` and `lib/patra.cyr` are byte-identical
to the pinned tags' bundles. `cyrius.lock` was regenerated from an empty `lib/` and is
byte-identical across a second `lib sync` → `deps` → `deps --verify`.

### Changed — bote 3.4.10 → 3.7.5: what nein's MCP tools see

Every bote symbol nein calls has the same arity and return at 3.7.5, and the core bundle adds no
name that collides with nein's. Checked two ways: a function-body diff of `dist/bote-core.cyr`
between the two tags, and the bundle's 533 top-level names intersected with nein's 532 top-level
fn / var / const names and 147 enum members (empty). Three things change what nein's tools do,
none of them on nein's side:

- **Argument keys match as what they decode to** (bote 3.4.15). `jsonx_get_str` / `jsonx_get_raw`
  now share one key scanner that decodes escapes, so `{"port":22}` finds `port`; it used to read
  as missing. bote's reason is a security one: an escaped key could slip past a type check its
  plain spelling would meet. The first occurrence of a key still wins and values still come back
  raw. Either way nein re-validates every value itself (protocol, port range,
  `validate_identifier`, `validate_addr`).
- **Envelopes are valid UTF-8** (3.4.15). `_json_emit_escaped`, which builds nein's MCP envelope,
  now replaces an invalid UTF-8 sequence with U+FFFD. Output differs only when nft rule text carries
  invalid UTF-8; a strict client used to refuse the whole message.
- **`claims` can now be real.** A handler receives 0 when the host configures no auth, and a
  NUL-terminated heap copy of the verified token when HTTP or WebSocket auth is configured. nein
  passes it to the host's gate unchanged and never reads it, so behaviour is correct. But
  `src/lib/mcp.cyr` and `docs/guides/mcp-host-integration.md` both told hosts it was "a reserved 0",
  which would steer a host away from gating on real identity. Both are corrected. So are two other
  stale `mcp.cyr` comments: one pointed at the `src/vendor/bote-core.cyr` retired at 1.6.1, and one
  said bote-core omits `content.cyr`, which it ships.

bote-core 3.7.5 states **"Minimum cyrius: 6.7.13"** for both its bundles, and says 6.7.2–6.7.12
still compile `dist/bote-core.cyr`, the only one nein uses. That is bote's measurement; it was not
repeated here. nein itself is built and tested on 6.7.18 only. Its sidecar moved from
`hashmap bayan sigil ct` to `hashmap`; nein declares all four itself.

### Changed — the resolved tree: 63 → 71 files

`lib/bayan.cyr` in the 6.7.18 snapshot includes `lib/math.cyr` and the `lib/unicode/` casefold and
categories tables, so **`math`** and the **`unicode`** family (7 files) arrive undeclared. Both are
added to `ACCEPTED_TRANSITIVES` with their provenance. nein calls neither.

### Performance

**0 regressions across all 48 benchmarks, now under the real gate.** Against the 1.6.10 baseline
every benchmark sits between −67% and +5.4%. The largest slowdown, `nat_range_render` at +3–5%, has
read the same since 1.7.1. `nein_ok` 15 → 5 ns, `validate_identifier/short` 62 → 38–39 ns,
`validate_family` 57 → 46–47 ns.

**Binary size, 1.8.0 → 1.8.1.** On x86_64 with `CYRIUS_DCE=1`, 6.7.18 compacts dead code where
earlier toolchains only NOP-filled it: **2,342,176 → 730,184 bytes** (1,978,497 bytes eliminated).
Without DCE the host build grows 2,342,176 → **2,708,552** (+15.6%). That growth is not
attributed per dependency. The largest source growth is bote-core (154 → 255 KB) and patra
(340 → 419 KB). `--aarch64` (DCE) 2,722,800 → **3,142,440**, `--agnos` 2,318,232 →
**2,688,744**; neither compacts.

## [1.8.0] — 2026-11-02

**cyrius 6.6.20 → 6.7.9, the 6.7 language line, and every git dep moved with it.** No nein source
change was needed. **754 unit + 18 integration assertions** pass, 5/5 fuzz harnesses pass, host /
`--aarch64` / `--agnos` builds clean with no nein-side warning under `CYRIUS_TYPE_CHECK=1`, every
CI gate green locally. 394 public fns, API snapshot unchanged.

**A minor, not a patch, because of what it asks of consumers.** bote-core 3.4.x needs **cyrius ≥
6.7.2** (bote 3.4.9 measured it: 6.6.20 stops at `src/log.cyr` with `expected '=', got identifier
'BOTE_LOG_LINE_BYTES'`), and nein's `[deps.bote-core]` resolves transitively into every consumer.

### ⚠ Consumers — cyrius 6.7.2 or later

A consumer still on cyrius 6.6.x **stays on nein 1.7.1**, which is the newest nein built on 6.6.20.
Today that is every known consumer: daimon 2.4.4 (6.6.20, pins nein 1.7.0), stiva 3.0.22 (6.6.10)
and aegis 1.1.8 (6.6.2). Each takes 1.8.0 when it moves its own pin to 6.7.x; nothing in nein's API
changes underneath them.

### Checked — the 6.7 language changes against nein's source

6.7.x changes what some existing code *means*, not only whether it compiles, so the tree was swept
for each construct rather than trusting a green build:

- **6.7.3: `!` is a real operator.** Until then the lexer silently dropped a lone `!`, so
  `if (!ok)` compiled as `if (ok)`. A grep over `src/`, `tests/`, the benches and the fuzz drivers,
  with strings and comments stripped, finds **no lone `!`**, so nothing in nein changes meaning.
- **Newly reserved words** (`trait` 6.7.0, `const` 6.7.2, `true` / `false` 6.7.3, `do` 6.7.5,
  `dyn` 6.7.8): none is used as an identifier. The only hits are comments.
- **6.7.0 `impl` `self`, 6.7.8 narrow `*T` dereference, 6.7.9 pointer arithmetic through operators
  and unary `-` / `~` on constants:** nein has no `impl` blocks, no typed-pointer declarations and
  no unary operator on a constant, so none of them reaches it.

### Changed — pins

| dep | was | now | pinned to cyrius | | dep | was | now | pinned to cyrius |
|---|---|---|---|---|---|---|---|---|
| cyrius | 6.6.20 | **6.7.9** | | | sigil | 3.13.10 | **3.13.11** | 6.7.5 |
| bote-core | 3.3.17 | **3.4.10** | 6.7.9 | | patra | 1.15.2 | **1.16.0** | 6.7.5 |
| libro | 2.10.8 | **2.11.0** | 6.7.9 | | majra | 2.9.3 | **2.12.0** | 6.7.9 |

libro, majra and bote are each at the newest tag pinned at or below 6.7.9 (the next of each pins
6.7.18), and agree with each other: bote 3.4.10 pins libro 2.11.0 + majra 2.12.0, and libro 2.11.0
pins patra 1.16.0. `lib/` holds the same 63 modules as 1.7.1, and `cyrius.lock` was regenerated
from an empty `lib/` and is byte-identical across a second `lib sync` → `deps` → `deps --verify`.

### Changed — sigil and patra pin what the toolchain actually compiles

sigil is **3.13.11, not the newest eligible 3.13.15**. The cyrius snapshot ships sigil and patra as
stdlib leaves, and for sigil cyrius keeps the snapshot copy over the dep artifact (`refusing to
overwrite stdlib leaf 'sigil'`), so the snapshot's version is what reaches the binary whatever the
pin says. The 6.7.9 snapshot folds **sigil 3.13.11 / patra 1.16.0**; sigil 3.13.12–3.13.15 also pin
6.7.9 but were tagged after it. A first pass pinned 3.13.15 and recorded a commit in `cyrius.lock` for
code that never compiled in. The pin now matches the snapshot, and `lib/sigil.cyr` /
`lib/patra.cyr` are byte-identical to the pinned tags' `dist/` bundles.

This is what every earlier release did (6.6.6 folded 3.12.18 / 1.14.3, 6.6.20 folded 3.13.10 /
1.15.2). At 1.7.1 it coincided with "newest tag pinned at or below the toolchain", which is why
that was the only rule `dependencies.md` stated. It now states both.

libro 2.11.0 asks for sigil 3.13.12; nein's root pin wins (`cyrius deps` notes `sigil 3.13.12
(wanted by libro) not used`). Overriding libro's sigil choice is half of what the explicit pin is for.

### Changed — bote 3.3 → 3.4: what an MCP host sees

- **Tool definitions are checked and schemas compiled at registration** (bote 3.4.8).
  `registry_register` now refuses a malformed definition, and refused tools are simply absent.
  **All six nein tools are accepted.** The registration test asserts each lands in the registry and
  `registry_len == 6`, so a refusal fails the suite. nein's input schemas declare no properties, so
  bote enforces nothing beyond them and argument checking stays where it was, in nein's handlers.
- **Results are coerced to CallToolResults** (3.4.8). nein's handlers already return one
  (`_mcp_result`), so their output is unchanged.
- **Control bytes are escaped in MCP envelopes** (3.4.6). The escaper nein's envelope uses,
  `_json_emit_escaped`, copied bytes below 0x20 other than LF / CR / TAB through raw, so an envelope
  carrying one was not valid JSON. bote now emits `\b \f` or `\u00XX`, and nein's envelopes inherit
  that with no change on nein's side.

### Performance

0 regressions. Compared by hand across **all 48 benchmarks** against the last committed baseline
(1.6.10 on cyrius 6.5.33). 1.8.0 over two runs; 1.7.1's ns figures over two, its µs figures one:

| bench | 1.6.10 | 1.7.1 | 1.8.0 | | bench | 1.6.10 | 1.7.1 | 1.8.0 |
|---|---|---|---|---|---|---|---|---|
| `nein_ok` | 15 | 5–6 | 5–6 | | `validate_addr/ipv4` | 145 | 161–164 | **134–137** |
| `validate_identifier/short` | 62 | 39 | 39–40 | | `firewall_1000_rules_validate` | 282 µs | 249 µs | 249–254 µs |
| `nat_validate` | 435 | 367–369 | 364–376 | | `engine_100_agents_validate` | 594 µs | 543 µs | 543–562 µs |
| `deep_protocol_validate` | 628 | 552–559 | 573–583 | | `firewall_1000_rules_render` | 1.21 ms | 1.24 ms | 1.23–1.27 ms |

ns unless marked. 1.7.1's one consistent slowdown, `validate_addr/ipv4`, is gone; it is now 5–8%
faster than the baseline. Every µs / ms bench is within noise of the baseline. The one single-run
outlier, `basic_host_firewall` at +17.4% (that run's max was 2× its min), read −3.4% on the second run.

⚠ **Why "by hand": the bench-regression gate is blind above 1 µs.** `scripts/bench-regression.sh`
parses `([0-9]+)(ns|us|ms) avg`, and `cyrius bench` prints fractional µs / ms (`1.028us`,
`1.270ms`), so every benchmark at or above 1 µs (**27 of 48**, including every large-ruleset one)
is skipped without a word. The gate reported "22 checked" at 1.7.1 and "21 checked" here only
because `set_render` crossed 1 µs between runs. `scripts/bench-track.sh` parses decimals
correctly, so the committed baselines are sound. Only the gate is affected. Recorded in the roadmap;
not changed in this release.

Binary size, 1.7.1 → 1.8.0: host 2,300,536 → **2,342,176 bytes**, `--aarch64` 2,656,600 →
**2,722,800**, `--agnos` 2,276,576 → **2,318,232**.

## [1.7.1] — 2026-11-02

**cyrius 6.6.6 → 6.6.20, and every git dep moved to the newest tag pinned at or below it.** The dep
set is the one daimon 2.4.4 already ships on 6.6.20, so a host vendoring both now resolves one
version of each library. **754 unit + 18 integration assertions** pass, 5/5 fuzz harnesses pass,
host / `--aarch64` / `--agnos` builds clean, every CI gate green locally. 394 public fns, API
snapshot unchanged.

### Changed — pins

| dep | was | now | pinned to cyrius | | dep | was | now | pinned to cyrius |
|---|---|---|---|---|---|---|---|---|
| cyrius | 6.6.6 | **6.6.20** | | | sigil | 3.12.18 | **3.13.10** | 6.6.18 |
| bote-core | 3.3.13 | **3.3.17** | 6.6.20 | | patra | 1.14.3 | **1.15.2** | 6.6.18 |
| libro | 2.10.3 | **2.10.8** | 6.6.20 | | majra | 2.9.1 | **2.9.3** | 6.6.20 |

Each is the newest tag whose own `cyrius` pin is ≤ 6.6.20 — the next tag of every one moves to 6.7.x.
They also agree with each other: libro 2.10.8 pins sigil 3.13.10 + patra 1.15.2, and bote 3.3.17 pins
libro 2.10.8 + majra 2.9.3.

### Fixed — four MCP response sites would have failed the type-check gate

cyrius 6.6.13 started reporting `str_data(..)` passed to a `: cstring` parameter, because a `Str`'s
bytes are not NUL-terminated at its length in general (`str_sub` / `str_split` borrow their
parent's). Four handlers in `src/lib/mcp.cyr` passed `str_data(str_builder_build(sb))` to `_mcp_ok`,
and CI's type-check gate fails on any warning from nein's own files — **injection-verified**: the
1.7.0 `mcp.cyr` fails the gate at 6.6.20 with exactly those four warnings.

**Not a live bug, and fixed without a copy.** A *fresh* `str_builder_build` is the case where the
bytes ARE terminated: `lib/str.cyr` allocates `total + 1` and writes the NUL as documented contract.
All six builder-to-cstring hand-offs in the module (the four flagged, plus two `: cstring` returns
the check does not cover) now go through one helper, `_mcp_sb_cstr(sb)`, which names that contract,
so the reliance lives in one place instead of six. Private, so the API surface is unchanged.

### Changed — `dist/*.deps` sidecars shrank to `syscalls`

cyrius 6.6.18 derives a sidecar **only** by compiling the bundle on its own across six targets;
`[deps] stdlib` no longer leaks into it. `dist/nein.deps` goes from 31 leaves to **`syscalls`**,
`dist/nein-mcp.deps` from 21 to **`syscalls`**, and each bundle gains a compile-verified
`include "lib/syscalls.cyr"` requires block. This is the toolchain's new contract, not a nein change:
libro 2.10.8's sidecar went 28 → 1 (`hashmap`) and bote-core 3.3.17's 11 → 4 in the same move.

⚠ **Consumers**: declare every stdlib leaf you use in your own `[deps] stdlib` instead of relying on
nein's sidecar to bring it. A missing one now fails your build with
`hint: '<fn>' is defined by stdlib leaf '<leaf>' — add it to [deps] stdlib`. daimon already builds
this way on 6.6.20; stiva (6.6.10) and aegis (6.6.2) will meet it when they move their pins.

### Changed — the resolved tree lost 19 modules it never used

`lib/` goes from 77 files to **63**. The TLS stack (`tls` + seven `tls_native_*`), `dynlib`,
`fdlopen`, `async`, `sandhi` and `test` stop arriving: they came only through majra's and libro's
over-reporting sidecars, which 6.6.18 corrected. Two arrive new: `poison` (6.6.18 allocator
poisoning behind `cyrius fuzz --poison`; `lib/alloc.cyr` and `lib/freelist.cyr` include it
unconditionally) and `hashmap_fast` (vendored beside `hashmap`; nothing includes it).

`scripts/supply-chain.sh`'s `ACCEPTED_TRANSITIVES` goes from 19 entries to **6** — `poison` added,
the 14 that no longer arrive **pruned**. The list exists so the next arrival fails the build; an
entry for a module that has left would let it come back unnoticed.

### Changed — `cyrius.lock` regenerated for the new pin

A plain `cyrius lib sync` after the pin move restamps the lock to 6.6.20 but leaves the transitive
leaves (`boxed`, `hashseed`, `mmap`, `sigil`, `sys`) at their 6.6.6 hashes, and the following
`cyrius deps` then refuses them as "changed under an unchanged pin". The lock was regenerated from an
empty `lib/` instead: one commit row per dep, 63 hash rows for 63 files, and a second
`lib sync` → `deps` → `deps --verify` pass leaves it byte-identical. See the roadmap's traps.

### Performance

0 regressions across the 22 gated benchmarks against the last committed baseline, stable over two
runs (ns/op). That baseline is **1.6.10 on cyrius 6.5.33** — no baseline was recorded at 1.6.11,
1.6.12 or 1.7.0 — so these deltas span three toolchain moves, not this one alone.

| bench | 1.6.10 | 1.7.1 | | bench | 1.6.10 | 1.7.1 |
|---|---|---|---|---|---|---|
| `nein_ok` | 15 | 5–6 | | `validate_comment` | 511 | 427–435 |
| `nein_err` | 16 | 7 | | `nat_validate` | 435 | 367–369 |
| `validate_identifier/short` | 62 | 39 | | `deep_protocol_validate` | 628 | 552–559 |
| `validate_family` | 57 | 48 | | `validate_addr/ipv4` | 145 | **161–164** |

`validate_addr/ipv4` is the one consistent slowdown (+11–13%), well inside its 90% threshold.

Binary size, 1.6.12 → 1.7.1: host 2,698,904 → **2,300,536 bytes** (identical with and without
`CYRIUS_DCE=1` — x86_64 NOP-fills dead code rather than compacting it), `--agnos` 2,654,128 →
**2,276,576 bytes**.

## [1.7.0] — 2026-09-22

**The error enum is fully namespaced.** The last four bare `ERR_*` members are now `NEIN_ERR_*`,
closing the only `lint_error_enum_namespace` finding left in the tree. **754 tests** pass, host and
`--agnos` builds clean, supply-chain PASS.

### Breaking — `ERR_NFT_FAILED` · `ERR_INVALID_RULE` · `ERR_TABLE_NOT_FOUND` · `ERR_CHAIN_NOT_FOUND`

Renamed to `NEIN_ERR_NFT_FAILED`, `NEIN_ERR_INVALID_RULE`, `NEIN_ERR_TABLE_NOT_FOUND`,
`NEIN_ERR_CHAIN_NOT_FOUND`. 88 call sites across `src/`, `tests/` and `docs/`.

⚠ **Source-breaking, ABI-compatible — which is why this is a MINOR and not a MAJOR.** The **values
are unchanged** (1..4), so `nein_err_code()` returns exactly what it always did and any consumer
reading integer codes — over MCP, across a wire, out of a log — is **unaffected**. Only a consumer
naming the bare *symbol* at compile time must update, and it fails loudly at build rather than
silently taking a neighbour's value.

**Migration**: mechanical, and the compiler finds every site.

```sh
sed -i -E 's/\bERR_(NFT_FAILED|INVALID_RULE|TABLE_NOT_FOUND|CHAIN_NOT_FOUND)\b/NEIN_ERR_\1/g' <your sources>
```

The `\b` word boundary makes it idempotent: an already-prefixed `NEIN_ERR_NFT_FAILED` does not
match, because there is no boundary between `N` and `E`.

**Why now.** A bare `ERR_*` is reserved for the sakshi base logger, and cyrius's enum constants share
one flat namespace — so any sibling library included in the same single-pass build can clobber them
with last-definition-wins. `src/lib/error.cyr` has documented that hazard since 1.5.4 and prefixed
every member added *after* it: agnosys-core's bare `ERR_PERMISSION_DENIED`/`ERR_IO` forced the first
three, and from 1.6.0 bote's `BoteErrTag` defines a bare `ERR_PARSE` (=4) and `ERR_IO` (=11) — which
collides with nein's `ERR_CHAIN_NOT_FOUND` (=4) by value in any host linking both. The reasoning
applied to all four from the start; only the later members were ever migrated. daimon hit exactly
this class from the other direction and renamed its own constants to `DAIMON_ERR_*` at its 1.4.2.

## [1.6.12] — 2026-09-22

**Toolchain and dependency refresh, plus one packaging fix that only a bote-hosting consumer can
see.** Cut so daimon can adopt `dist/nein-mcp.cyr`: at 1.6.11 the bundle did not link into a host
that vendors current bote. **754 tests** pass, build clean.

### Fixed — `bridge_config_new` collided with bote's at a different arity

`dist/nein-mcp.cyr` carried `src/lib/bridge.cyr`, whose `bridge_config_new(bridge_name, subnet,
outbound_iface)` (3 args, 32-byte struct — a *network* bridge) has the same name as bote's
`bridge_config_new(addr, port)` (2 args, 48-byte struct — an *HTTP* bridge). Unrelated concepts,
identical name. In a host that vendors both, cyrius reports:

```
error: duplicate fn 'bridge_config_new' disagrees about arity: this one takes 3,
       the one in lib/bote.cyr takes 2 (last definition wins, so calls to the
       other arity would silently mis-bind)
```

and **refuses to emit the binary**. Since the MCP bundle's entire audience is bote hosts, the bundle
was unusable by design-intent consumers. Worse than the refusal would have been the alternative:
nein's 3-arg/32-byte version winning while bote's caller writes its `bearer_ctx` at +40 — past the
end of a 32-byte allocation.

**Fixed by scope, not by rename.** `src/lib/bridge.cyr` is dropped from the `[lib.mcp]` profile.
Neither `mcp.cyr` nor `sign.cyr` references a single `bridge_*` symbol, and no other module in the
profile does either (`builder.cyr`'s `bridge_name` is a parameter name, not nein's accessor) — so
the module was in the bundle without being reachable from it. **This is not a breaking change**:
`bridge_config_new` and the whole bridge surface stay in `[lib]` and `dist/nein.cyr` exactly as
before; only the MCP bundle, which never used them, stops shipping them.

`dist/nein-mcp.cyr`: 237,170 → **224,646 bytes**. Its `.deps` sidecar is now 21 stdlib leaves with
no named-package entries, matching the guide's contract that the bundle leaves bote and sigil
symbols for the host to supply.

### Fixed — the nft-apply path was a hard compile error on `--agnos`

`src/lib/apply.cyr` drives **Linux netfilter**: it forks, wires pipes with `sys_dup2`, and execs
`/usr/sbin/nft` via `sys_execve`. agnos has neither syscall — it is spawn-not-fork-exec
(`sys_spawn_path` #43) and offers `sys_dup` / `sys_exec_redirect`, not `dup2` — so both were
*reachable* undefined functions and cyrius refused to emit a binary. **No consumer could build
`dist/nein-mcp.cyr` for agnos at all**, which is where daimon hit it.

**Mapped to a refusal, not to the agnos syscalls.** Shimming `dup2`→`exec_redirect` and
`execve`→`spawn_path` would compile and then lie: it would fork, spawn a path that is not there, and
report a generic nft failure. agnos has its own network stack (`sys_net_config` and peers) and **no
nftables at all**, so there is nothing to port until nein grows an agnos *backend* — a different
piece of work from a syscall shim. Both `_run_nft_stdin` and `_run_nft_capture` now fail closed at
the entry point on agnos with a specific message ("nftables backend unavailable on agnos ... refusing
rather than half-applying"), so the caller gets a diagnosable refusal and the firewall is never
half-applied. `sys_dup2` becomes unreachable and DCE NOPs it.

`cyrius build --agnos` now succeeds: **2,654,128 bytes**. The Linux path is byte-for-byte unchanged
— 754 assertions pass, host build unchanged at 2,698,904 bytes.

### Fixed — `sys_waitpid` arity, same class

Five sites in `apply.cyr` called the 3-arg Linux `sys_waitpid(pid, &status, 0)`. agnos's `waitpid`
(#4) takes **one** argument, is non-blocking by design, and answers exit_code / **-2 (WOULD_BLOCK)** /
-1 — the kernel notes "-2 vs -1 IS THE WHOLE CONTRACT". All five now route through `_nein_waitpid`,
which normalises both and synthesises a Linux-shaped status word (`exit_code << 8`) so the existing
`WEXITSTATUS` decoding is unchanged.

### Fixed — supply-chain gate

`scripts/supply-chain.sh` failed on two undeclared modules in `lib/`. Both are legitimate and are now
in `ACCEPTED_TRANSITIVES` with their provenance recorded:

- **`alloc_cx`** — the allocator peer for cyrius's cx bytecode target, included unconditionally by
  `lib/alloc.cyr`. It does not exist in the 6.6.4 snapshot; it arrived with this release's
  6.6.2 → 6.6.6 bump. nein reaches none of it.
- **`sys`** — named by the **libro 2.10.3** and **majra 2.9.1** sidecars, both bumped here. It is
  load-bearing because sigil 3.12.18's `agnosys_uname` calls `sys_uname` from `lib/sys.cyr` rather
  than a raw `syscall(63)` — which is also why `duplicate fn 'uname_release'` warns on units linking
  both (upstream sigil packaging, harmless).

### Changed — pins

| dep | was | now | | dep | was | now |
|---|---|---|---|---|---|---|
| cyrius | 6.6.2 | **6.6.6** | | sigil | 3.12.16 | **3.12.18** |
| bote-core | 3.3.7 | **3.3.13** | | patra | 1.14.1 | **1.14.3** |
| libro | 2.10.0 | **2.10.3** | | majra | 2.7.1 | **2.9.1** |

The bote skew was the second half of why 1.6.11 would not link into daimon: the bundle carried bote
3.3.7 symbols while the host vendored 3.3.13, producing 249 `duplicate fn` warnings between two
versions of the same library. At a matched pin those become same-version duplicates.

⚠ **Residual, and it is a packaging question rather than a defect.** nein declares
`[deps.bote-core]` for its own build, and `cyrius deps` resolves that transitively, so a host that
already vendors the full `dist/bote.cyr` ends up with both packagings and ~249 benign
`duplicate fn (last definition wins)` warnings — identical bodies at a matched version, so last-wins
is a no-op. It does not block the build. Whether the MCP bundle's sidecar should suppress a
host-supplied dep is worth settling before the next consumer adopts it.

## [1.6.11] — 2026-09-10

**cyrius 6.5.33 → 6.6.2 — the `Result` / `Option` / `Either` value form.** 754
unit + 18 integration assertions hold, 5 fuzz harnesses pass, 21 benchmarks show
0 regressions (most are faster: the value form constructs a Result in 0 bytes).
Dependency pins refreshed alongside. 394 public fns.

### Security — 104 error paths were failing OPEN

⛔ **This is the headline and it is not cosmetic.** Since cyrius 6.6.0 a
`Result` is a two-register `(tag, payload)` value. nein's validation chains were
written for the old boxed form:

```
var vr = validate_identifier(table);
if (is_err_result(vr) == 1) { return vr; }
```

`var vr = f()` binds only the **tag**, so `return vr;` hands the caller the
payload alone. An `Err(ERR_INVALID_RULE)` propagated this way arrives with
`tag = ERR_INVALID_RULE` and `is_err_result == 0` — **an error that reads as
success**. Every rule, NAT, set, table, chain, policy, geoip, mesh, bridge and
apply validator in `src/lib/` was on this path: 104 sites across 15 files, of
which `apply.cyr` alone held 24. All now bind both halves and propagate with
`return Err(v);`.

The practical shape of the bug: `_validate_rule_args` rejecting an
injection-bearing table name, and `add_rule_live` reading that rejection as a
pass.

### Changed — toolchain and dependency pins

| dep | was | now |
|---|---|---|
| cyrius | 6.5.33 | **6.6.2** |
| libro | 2.8.8 | **2.10.0** |
| majra | 2.6.7 | **2.7.1** |
| bote-core | 3.3.2 | **3.3.7** |
| sigil | 3.12.9 | **3.12.16** |
| patra | 1.13.9 | **1.14.1** |

The majra bump is load-bearing: at 2.6.7 `lib/majra.cyr`'s `_sub_new` collided
with libro's at a different arity, which cyrius 6.6.2 promotes from a silent
"last definition wins" to a hard error. majra 2.7.1 renamed it `_majra_sub_new`.

### Changed — `nein_err_code` takes both halves

`nein_err_code(r)` called the `payload()` accessor cyrius 6.6.0 deleted. It is
now `nein_err_code(tag, val)` and returns 0 for an `Ok`. This is the only
public-surface change in this release; `docs/api-surface.snapshot` records it as
`error::nein_err_code/1` → `/2`.

### Fixed — the type-check gate vs. a cyrius false positive

cyrius 6.6.x's pair-return check does not exempt the **nullary** variant
constructor. `None()` carries no payload, so it needs no second register, and
`lib/tagged.cyr` documents exactly that: *"`None()` returns its tag ALONE and is
correctly NOT pair-returning."* The compiler warns anyway, on nein's four
`return None();` sites (`bridge.cyr:202`, `engine.cyr:388/393/409`). Verified
against a minimal reproducer: the warning fires, and the runtime is correct.

The gate could not simply filter the message, because **its text is identical to
a real propagation trap** — filtering on text would have blinded this gate to
the exact class described above. It now decides from the **source line**,
derived independently of the message: a real trap returns a bound variable, a
nullary return is literally `return None();`. Anything else still fails.
Injection-verified: reverting one `return Err(vr2_v);` to `return vr2_v;` in
`bridge.cyr` turns the gate red.

The gate also stops failing on `refusing to overwrite stdlib leaf` for sigil and
patra. Removing those `[deps.*]` pins to silence it was measured and is **worse**
— libro's sidecar then resolves its thin sigil sub-bundles (`sigil-mldsa`,
`sigil-x509`, …) into `lib/`, colliding with the full bundle across dozens of
`duplicate fn` warnings. The pins stay; the notice is named explicitly so a
different resolver warning still fails.

### Changed — supply-chain policy accepts two new stdlib transitives

`boxed` (the boxed Result/Option surface cyrius 6.6.0 split out of `tagged.cyr`)
and `hashseed` (per-process randomized hash seeding, reached through `hashmap`)
now arrive in `lib/`. Both recorded in `scripts/supply-chain.sh` and documented
in `docs/development/dependencies.md`. Note that map iteration order now differs
between processes.

## [1.6.10] — 2026-08-21

**Closes every remaining open finding from the 2026-08-21 P(-1) audit.** All
three open HIGH items and eight of the ten MEDIUM are fixed, along with all six
confirmed documentation errors. 754 unit + 18 integration assertions (was 729),
394 public fns.

### Security

- **HIGH — SIGPIPE was never ignored, so a dead nft killed the host process.**
  The parent wrote the ruleset with a flagless `sys_write`; if the child was
  already gone — failed execve, early parse-error exit, OOM kill — SIGPIPE's
  default disposition terminated **the entire calling process**, not just the
  apply. Reproduced as exit 141. It also falsified threat-model T-4's claim
  that the parent observes the child's exit status on execve failure.

  Fixed with `signal_ignore(13)`, applied once and latched before the first
  write. This is process-wide state, so it is explicit rather than silent:
  `nein_set_sigpipe_guard(0)` turns it off for a host that manages SIGPIPE
  itself, and `nein_sigpipe_guard()` reports it. With SIGPIPE ignored the write
  returns `-EPIPE`, which the loop now treats as a hard error.

- **HIGH — `diff_compute` ignored rule order.** Each chain was treated as an
  unordered set: any target rule whose body already existed live counted as
  satisfied, and every other became `add rule …`, which nft **appends**. Rule
  order is nftables' evaluation semantics, so a partial diff could leave a
  chain matching neither the old nor the target ruleset. The concrete case:
  live `input` holds `ip saddr 10.0.0.0/8 accept`, the target prepends
  `ip saddr 10.0.0.5/32 drop` to block a compromised host — the accept already
  matched, so only the drop was emitted, and it landed *after* the accept.
  **The host stayed permitted.** `diff.cyr`'s header called this strategy
  "conservative but always correct"; it was not, and that comment is corrected.

  Chains are now compared as **ordered sequences**. A chain already in sync
  emits nothing, so the common no-op case stays free; a chain that differs in
  any way is rebuilt — every live rule deleted, every target rule re-added in
  order. Safe because `diff_apply` batches all ops into a single `nft -f -` and
  nftables commits a batch atomically, so no packet observes a half-built
  chain. If a differing chain holds a live rule with no usable handle it cannot
  be deleted, and re-adding on top would duplicate rather than replace — such a
  chain is skipped with an error rather than half-converged.

- **HIGH — `_strip_handle_suffix` had no quote awareness.** It scanned
  backwards for the last literal ` # handle ` regardless of quoting, so a rule
  whose *comment* contained that text had its body truncated at the comment and
  its handle read out of comment text — and the mis-parsed rule then drove
  add/delete decisions. The scan now runs forward tracking quote state and only
  accepts a marker outside quotes.

- **MEDIUM — `#` was absent from the rejected character set.** nft treats it as
  a comment to end-of-line. Verified against nftables 1.1.6:
  `… ip saddr 1.2.3.4 accept # drop` applies as an **accept** — the intended
  verdict vanishes with no error. Now rejected by `validate_nft_element`, which
  guards everything interpolated *unquoted* into nft grammar (whole rule bodies
  via `add_rule_live`, set/map elements, define values, tcp-flag and set-lookup
  fields). Deliberately **not** added to the shared dangerous-character set:
  comments and log prefixes render inside double quotes where `#` is ordinary,
  and rejecting it there would break the legitimate `comment "port 80 # web"`
  for no security gain.

- **MEDIUM — signing accepted a body containing its own envelope delimiter.**
  A rule comment of `-----END NFT RULESET-----` passes `validate_comment` (25
  chars, no quote, no dangerous byte) and landed in the signed body verbatim,
  making the envelope self-ambiguous. `sign_ruleset_body` now refuses such a
  body; there is no legitimate reason for an nft ruleset to contain those
  strings. The parsed `nein-sig-keyid` is also validated on the way in — it
  arrives from an untrusted envelope and sits *outside* the signed body, so no
  signature covers it.

### Fixed

- **`sys_waitpid`'s return was unchecked** (both spawn helpers). On failure
  waitpid does not write `status`, which stays 0 — and `WIFEXITED(0)==1` /
  `WEXITSTATUS(0)==0` decodes that as a clean exit-zero child, so a failed
  apply reported **success**. Reachable whenever the host installs a SIGCHLD
  reaper or sets SIGCHLD to `SIG_IGN`, which process supervisors — nein's own
  consumers — routinely do. Now checked, with `-EINTR` retried.
- **A truncated stdin write was reported as success.** The loop broke on
  `n <= 0` and never compared `written` against `input_len`, so a partial
  ruleset that still happened to parse was applied by nft, which exited 0.
  Now fails closed, reaping the child first; `-EINTR` is retried.
- **The child could destroy its own stdio.** `sys_dup2(src, dst)` followed by
  an unconditional `sys_close(src)` wipes the descriptor when `src == dst` —
  and it can: a host that daemonizes by closing fds 0/1/2 makes `sys_pipe` hand
  out exactly those numbers. `dup2` returns were also ignored in all three
  places. Both fixed via a shared `_child_redirect` helper.
- **Rule handles could overflow.** `handle = handle * 10 + digit` had no bound,
  so a 20-digit run wrapped and produced a `delete rule … handle <wrapped>`
  that could target an unrelated rule. Runs longer than 18 digits, and markers
  with no digits, now yield handle 0 — which `_emit_del_rule` refuses to build
  an op from.

### Documentation

All six confirmed errors from the audit's LOW table:

- `SECURITY.md` claimed **8** numbered threats; the model has **11** (T-9
  signing, T-10 MCP access control, T-11 MCP argument injection were missing
  entirely).
- **ADR-0003** described Cargo feature flags, a gated `tokio` dependency and a
  `full` feature — none of which have existed since the port. Marked
  **Superseded** with what actually replaced it (the two `distlib` bundles),
  and left otherwise unedited per the ADR convention in `doc-health.md`:
  point-in-time records are superseded, not rewritten.
- `docs/architecture/overview.md` claimed `apply_ruleset_str` was the only
  public fn taking a `Str` (five do), and its `var buf[N]` inventory omitted
  both parsers' brace stacks.
- `docs/development/capability-map.md` credited the apply module with **3**
  subprocess binaries; there is **1**, the single pinned `/usr/sbin/nft`.
- `docs/guides/testing.md` still described `cyrius capacity --check` as
  informational; it has been a real gate since 1.6.5.

### Documentation

A **full staleness sweep** — the first since the v1.6.4 content pass. Four
releases had shipped against docs last content-refreshed at v1.6.5, so most
counts and several behavioural descriptions were wrong. Beyond the six audit
errors listed above:

- **`threat-model.md` T-7 was false on both halves, and hid a real gate gap.**
  It claimed "CI's build step prints any `duplicate fn` warnings (the toolchain
  emits them on stdout); a green build implies zero collisions." The warnings
  go to **stderr**, and `cyrius build` **exits 0** with duplicates present —
  reproduced with a two-`fn dupe()` file. The gate that does catch them is the
  type-check step, which had its own defect: `cyrius` prints its
  `compile … [arch] ` line **without a trailing newline**, so the first warning
  of every build was concatenated onto it and invisible to `^warning:`
  (verified — 10 occurrences of `warning:` in the output, 9 visible to the
  grep). Today the swallowed one is a `lib/` warning the filter drops anyway;
  that is luck, not design. **The gate now normalizes embedded warnings onto
  their own lines before grepping.** T-4's refresh marker and T-1's ct-state
  row (which still named the validator with no production callers) corrected
  in the same pass.
- **`threat-model.md` T-8's "no floating tags" was untrue of the fetch path.**
  The toolchain *payload* is version-pinned, but CI pipes
  `curl …/cyrius/main/scripts/install.sh | sh` — from the **`main` branch**.
  First-party repo, so accepted rather than blocking, but now stated honestly.
- **`capability-map.md` was missing the 1.6.10 `rt_sigaction` syscall.** It is
  a seccomp reference: a profile built from the older map **kills the first
  apply**. It also claimed the read-only MCP tools have no syscall surface —
  `nein_status` and `nein_list` both fork+execve nft to read the ruleset; only
  `nein_validate` is genuinely syscall-free.
- **`overview.md` still described feature-gated modules per ADR-0003**, which
  is superseded and describes Cargo features that have not existed since the
  port (`grep -rn '#ifdef' src/` → zero hits). Also 383→394 fns, 8→9
  validators, toolchain 6.4.x→6.5.33, consumer pin →1.6.10 with a "pin at or
  above 1.6.9" note.
- **`testing.md` documented a fuzz run that never existed** — "500 iterations
  under a 10-second wall clock timeout per file". CI runs a bare `cyrius fuzz`
  over fixed deterministic corpora. Its Coverage section still said coverage
  was unmeasured, and its "What CI Runs" list omitted eight gates.
- **`CONTRIBUTING.md` claimed integration tests sit behind a
  `NEIN_INTEGRATION=1` env gate.** No code has ever read that variable; CI
  runs them unconditionally. Its "full CI gate set" recipe was missing
  `cyrius deny` and all three script gates.
- **`README.md`**: 664→754 assertions, 31→48 benchmarks, and the
  idempotent-apply section rewritten for 1.6.10's ordered-rebuild semantics.
  All 47 fns used in its code examples were verified against the API snapshot.
- **`doc-health.md`** described v1.6.10 as "the `.deps` sidecar packaging fix"
  (that was v1.6.6) and carried five rows asserting counts "still accurate"
  that were not.
- **`roadmap.md` cleaned of completed work.** The v1.6.0/v1.6.1 shipped
  sections were removed — they were history, which this file's own policy says
  belongs in the CHANGELOG, and one still described the bote vendoring retired
  at v1.6.1. The gate and audit sections were condensed into "Recently closed"
  plus a "traps worth not re-stepping in" note. One forward principle was
  **retracted**: "the v1.5.0 byte-equality match is correct-by-construction;
  extend only when a consumer measures pain" — it was not correct, and no
  consumer would have measured pain before a packet got through.

### Known issues

Two MEDIUM findings remain open, both recorded in the audit: the pipe-ordering
deadlock in `_run_nft_stdin` (the full ruleset is written before stderr is
drained; verified *not* reachable with real nft, which needs >64 KiB of stderr
to trigger it), and the absence of replay binding on signed rulesets — nothing
ties a signature to a time, nonce, or ruleset version.

## [1.6.9] — 2026-08-21

**P(-1) scaffold-hardening review, and the two remaining quality gates.** A
seven-area security and correctness audit of v1.6.8, with every MEDIUM+ finding
handed to a separate adversarial verifier instructed to refute it. 53 findings
reported, 8 refuted or downgraded: **1 CRITICAL, 6 HIGH, 10 MEDIUM, 17 LOW
confirmed**. Five of the seven CRITICAL/HIGH are fixed here. Full report:
[`docs/audit/2026-08-21-audit.md`](docs/audit/2026-08-21-audit.md). 729 unit +
18 integration assertions (was 699), 48 benches, 392 public fns.

### Security

- **CRITICAL — the diff apply path performed no validation at all.**
  `nein_diff` → `diff_compute` → `diff_apply` reached `nft -f -` without ever
  calling `firewall_validate` or `chain_rule_validate`. `apply_firewall` has
  always validated the whole tree first; the diff path — added at 1.5.0 and
  documented in the README as the idempotent-apply entry point — did not, so
  every T-1 validator was bypassed on it. A rule comment of
  `evil" ; flush ruleset ; #` renders verbatim and closes its own quote.
  `nein_diff` now validates the target tree first, and `diff_target_rules`
  independently drops any rule failing `chain_rule_validate`, so the
  lower-level `diff_compute` + `diff_apply` pair is gated too.

- **HIGH — `MATCH_CT_STATE` was rendered into nft grammar unvalidated.**
  `rule_validate` had no branch for it, so the caller's string went straight
  into `ct state { … }`. `validate_ct_state` existed and **threat-model T-1
  named it as the mitigation covering this field** — but it had zero
  production callers. The documented control did not exist.
  `match_ct_state("established }\n accept\n ct state { new")` passed
  validation and turned a deny rule into an allow. Added
  `validate_ct_state_list` (the single-token validator could not be wired in
  directly — every real caller passes `"established, related"`) and a
  `MATCH_CT_STATE` branch in `rule_validate`.

- **HIGH — unrecognised nft block types desynced the brace stack (SIGSEGV).**
  `_classify_block_open` knew six openers; nft also emits `counter`, `quota`,
  `limit`, `synproxy`, `secmark`, `ct helper` and `ct expectation` at table
  level. Such a block pushed nothing but its closing `}` still popped, so the
  depth hit 0 *inside* the table, zeroing the current family/table and feeding
  NULL to `streq` → `strlen(0)`. **Reproduced as exit 139** from an ordinary
  ruleset containing a `counter` block. Fixed twice over: the classifier now
  knows all seven, and the rule-push site refuses to build a `LiveRule` with a
  NULL family/table/chain — so an opener added by a future nft release
  degrades to a dropped rule rather than a crash.

### Fixed

- **`nein_diff` listed the live ruleset without `-a`** (`diff.cyr:418`,
  `mcp.cyr:316`), so every parsed rule got handle 0 and every delete op was
  emitted as `delete rule … handle 0`. Since `diff_apply` batches all ops into
  one `nft -f -` transaction, nft rejected the **whole batch** — every add in
  the same run silently discarded, and the firewall never converged. Both now
  use the `list_ruleset_with_handles()` that already sat beside them.
- **A delete op could still be built with handle 0** from any line the parser
  failed to attribute. `_emit_del_rule` now returns nothing and logs, and the
  caller skips it — pushing a NULL would have hit `strlen(0)` in
  `str_builder_add_cstr`, the same crash class as the desync above.

### Added

- **`scripts/test-coverage.sh`** — API test-coverage gate, floor **64%**
  (251/392 public fns called by a test). This is what CLAUDE.md's long-standing
  "80%+ coverage target" was reaching for. **Not `cyrius coverage --min`:** that
  measures *reference* coverage (a dead-code metric, as its own output says),
  and on this tree its default mode walks only `src/main.cyr` and reports
  1/1 = **100%** — so `cyrius coverage --min 80` would pass vacuously while
  measuring nothing, making the claim look enforced when it is not.
- **`scripts/doc-coverage.sh`** — doc-coverage gate, floor **17%** (69/392).
  `cyrius doc --check` does the analysis but **exits 0 regardless** (verified
  against a file with 3/3 undocumented) and only examines the one file it is
  handed; this sums it across all modules and supplies the exit code.
- Both floors are **ratchets at the measured figure**, not targets — the
  test-coverage floor was raised 63% → 64% in this release when the hardening
  tests landed, which is the mechanism working.
- **`docs/audit/2026-08-21-audit.md`** — the P(-1) report: method, every
  confirmed finding with severity and failure path, what was fixed, what
  remains open, and the areas audited and found clean.
- **30 assertions** covering the fixes, including `test_parser_block_desync`
  replaying the exact input that produced exit 139.

### Changed

- **CLAUDE.md's "minimum 80%+ coverage target" reconciled with reality.** It
  was aspirational — no gate ever enforced it. Replaced with the two measured,
  gated figures and a note that 80% remains the direction of travel for API
  test coverage.

### Known issues

Recorded in the audit, not fixed here: `diff_compute` ignores rule **position**
(a re-added deny rule is appended *after* the accept it was meant to precede —
`diff.cyr`'s header comment calling the strategy "always correct" is wrong);
`_strip_handle_suffix` has no quote awareness; and **SIGPIPE is never ignored,
so writing to a dead nft terminates the whole calling process** (reproduced,
exit 141 — this also falsifies T-4's stated claim). Plus 10 MEDIUM, including
`sys_waitpid`'s unchecked return letting a failed apply report success, and `#`
missing from the dangerous-character set (verified against nftables 1.1.6:
`… accept # drop` applies as **accept**).

## [1.6.8] — 2026-08-21

**`rust-old/` deleted.** The preserved Rust tree (1,013 files, 9,338 lines)
that the Cyrius port kept for reference since v1.0.0 is gone, along with
`.cargo/config.toml`. Everything it held is in the Cyrius tree, intentionally
dropped with a documented reason, or in git history — see
[`docs/development/port-completeness.md`](docs/development/port-completeness.md).
The one thing with ongoing operational value, its `deny.toml` supply-chain
policy, was lifted into a first-party gate first. No source-logic or API
change (391 public fns unchanged); 699 unit + 18 integration assertions,
48 benches, 5 fuzz drivers green.

### Added

- **`scripts/supply-chain.sh` + [`docs/development/supply-chain-policy.md`](docs/development/supply-chain-policy.md)**
  — the Cyrius-side successor to `rust-old/deny.toml` (cargo-deny), wired as
  a CI gate. Eight checks against `cyrius.cyml` + `cyrius.lock`: allowed
  source prefixes, exact-tag pinning, no `path`/`branch`/`rev` deps, lockfile
  coverage with tag agreement, the 12-entry SPDX licence allow-list carried
  forward verbatim, no duplicate declarations, nein's own licence, and no
  undeclared modules in the resolved tree. Every check was negative-tested
  against a mutated manifest — a policy gate that cannot fail is decoration.

  **This did not go into `cyrius deny`, and the v1.6.7 roadmap entry saying it
  should was wrong.** Despite the name, `cyrius deny` is an include-path
  checker (it rejects absolute paths and `../` traversal) and takes no
  configuration; `cyrius vet`'s trusted-prefix set is compiled into the
  toolchain. Neither can express "only these sources, only these licences".
  The roadmap entry has been corrected.

- **`cyrius deny` wired into CI** — the real one, for what it actually does.
  It had never run; it passes (25 deps, 0 violations).

- **Six benchmarks, 43 → 48.** See **Fixed** — these close a gap the v1.6.7
  entry wrongly claimed was already closed.

### Fixed

- **Correction to v1.6.7: the scale-benchmark port was incomplete.** That
  entry claimed the suite had recovered *every* scale benchmark. A
  name-by-name diff at 1.6.8 found six that had not been ported:
  `bridge_large_render` / `bridge_large_to_firewall` (a real scale fixture —
  50 port mappings + 5 isolation groups; the Cyrius `bridge_render` used the
  *small* fixture, so the bridge path had no scale coverage at all), plus the
  `*_to_firewall` conversion family (`engine_100_agents_to_firewall`,
  `geoip_10_countries_to_firewall`, `mesh_to_firewall`), which times the build
  step apart from the render — an O(n²) assembly bug hides behind a linear
  render if only the render is measured. All six ported. Every one of the 33
  Rust benchmarks now maps to a Cyrius counterpart except `toml_parse_small`,
  which has no parser to measure.

- **Correction to `dependencies.md`: nein does pull a TLS stack.** The
  document stated bote's full-transport deps (`ws_server`, `tls`, `sandhi`)
  were "deliberately not declared" and that nein "terminates no sockets" —
  true about the declaration, misleading about the tree. Declaring nothing
  does not keep a module out of `./lib/`: `cyrius deps` also honours each git
  dep's `.deps` sidecar, and **`dist/majra.deps` requires `tls`, `dynlib`,
  `fdlopen`, `async` and `sandhi`**. A full TLS stack (`tls` plus seven
  `tls_native_*` modules) resolves into the tree via majra, not bote — 74
  files in `lib/` against 31 declared stdlib modules.

  nein declares none of them and calls none of them, and they are hash-pinned
  in `cyrius.lock` like everything else, so integrity was never in question —
  what was missing is anyone noticing. The 14 undeclared transitives are now
  enumerated in `supply-chain.sh`'s `ACCEPTED_TRANSITIVES` and documented in
  `dependencies.md`, and check 8 **fails the build on any module in `lib/`
  that is neither declared nor accepted**, so the next arrival is caught.

### Removed

- **`rust-old/`** — 1,013 tracked files. Recoverable via
  `git show <rev>:rust-old/...` at any commit through the v1.6.7 tag.
- **`.cargo/config.toml`** — a tracked, dead Cargo `[patch]` pointing
  `agnosys` at `../agnosys`, a dependency dropped at the agnosys → agnodrm
  decomposition and a path the docs already recorded as broken. It sat
  *outside* `rust-old/` and would have survived the removal. Its own comment
  claimed the file was gitignored; it was not.
- **Dead `.gitignore` entries** (`rust-old/target/`, `rust-old/Cargo.lock`)
  and their duplicate in CLAUDE.md's required-`.gitignore` template, which
  would otherwise have re-seeded them on the next scaffold check.

### Changed

- **Bench-regression gate: ns-bracket threshold 50% → 90%, plus per-benchmark
  overrides.** CI failed on `validate_iface` (+57.8%) against the 1.6.8
  baseline. It was not a regression in that benchmark — **every one of the 16
  ns-bracket benches was up, 21.5% to 57.8%, median ~34%**. That is a uniform
  machine shift, because baselines are recorded by `scripts/bench-track.sh` on
  whatever machine cuts the release and the gate then runs them on a shared
  GitHub runner.

  Raising only `validate_iface` would not have stopped the retries: at the old
  50% threshold `nein_ok` sat at **exactly 50.0%**, with `nein_err` (46.7%),
  `validate_identifier/long` (43.4%) and `validate_addr/ipv4` (40.3%) close
  behind — four more one jittery run from firing on code that had not changed.
  90% clears the worst observed shift with ~1.5× headroom; replaying the
  failing CI table gives 0 regressions and 40 points of headroom on the
  tightest bench.

  A `BENCH_NS_THRESHOLD` override table is added on top, with
  `validate_iface` at **120%** — it had both the widest local spread across
  the 1.6.5–1.6.8 baselines (112 → 101 → 102) and the worst single CI shift,
  so it earns a wider band than the bracket default.

  Verified the gate still gates: with three baselines artificially halved it
  fires on all three (~100% deltas), while `validate_iface` halved alongside
  them correctly stays quiet under its 120% band. The 50 ns absolute floor is
  unchanged and still suppresses tiny-op jitter.

  This is a stopgap, not the fix — the roadmap now carries the real one
  (stop comparing across machines).
- `docs/development/port-completeness.md` amended rather than deleted: the
  verdict is now past tense, the benchmark claim is corrected in place, and
  `rust-old/Cargo.toml` — skipped entirely by the v1.6.7 disposition table —
  is now judged (its `[features]` map is the one part with a live counterpart:
  the `#ifdef` module gating, one module per feature).
- `scripts/bench-track.sh` and `scripts/version-bump.sh` no longer reference
  the deleted tree; `SECURITY.md` and CLAUDE.md's architecture tree updated.

### Notes

- **What is NOT carried forward: `supply-chain/` (cargo-vet).** Those
  `audits.toml` records attested to crates.io packages (`serde`, `cfg-if`,
  `criterion`, …) that are not in nein's dependency graph — none survived the
  port. Re-creating them would mean attesting to packages nein does not use.
  Dependency integrity is `cyrius.lock` + `cyrius deps --verify`.
- **`[advisories]` has no successor either**, deliberately: there is no
  advisory database for AGNOS bundles to consume.

## [1.6.7] — 2026-08-21

**Closes every functional gap the Rust→Cyrius port-completeness audit found,
including one shipped bug.** A mechanical item-by-item comparison of the
preserved `rust-old/` tree against the Cyrius surface — 172 Rust public fns,
22 public enums, plus tests / benches / fuzz targets / examples — established
what was ported, what was intentionally dropped, and what had been missed. The
full record is [`docs/development/port-completeness.md`](docs/development/port-completeness.md),
which is the justification for deleting `rust-old/`. Public surface 383 → 391
fns (8 added, none removed); 699 unit + 18 integration assertions, 43 benches,
5 fuzz drivers green.

### Fixed

- **`dry_run` was write-only — a firewall marked dry-run was applied for
  real.** `firewall_set_dry_run()` / `firewall_dry_run()` existed and were
  tested, but nothing ever read the flag: `apply_firewall` validated,
  rendered, and applied unconditionally, and `nein_diff` did the same. A
  consumer that set dry-run and called apply **wrote rules to the live
  firewall**, while the API's shape promised the opposite. Rust's
  `Firewall::apply` and `Firewall::flush` both short-circuited on it; the port
  lost the behavior silently because Rust's `dry_run_does_not_apply`
  integration test had no Cyrius equivalent.

  Both apply paths now honor the flag. The check is `!= 0`, not `== 1` —
  fail-safe, so any non-zero value skips the apply rather than performing one.
  Dry-run still validates *and* renders, so a caller gets exactly the errors a
  real apply would raise; `nein_diff` returns the op set it would have
  applied. Covered by `test_dry_run_does_not_apply` and
  `test_dry_run_still_validates`: on a non-permissive host a real apply
  returns `Err` while a dry-run apply returns `Ok`, which is only possible if
  nft was never spawned.

### Added

- **`firewall_deduplicate(fw)`** — ports `Firewall::deduplicate`. Returns the
  number of rules removed. Duplicates are detected by comparing *rendered*
  text rather than struct fields, which also catches rules assembled by
  different code paths into the same line. Only **consecutive** duplicates
  collapse, matching Rust's `Vec::dedup` — deliberate, since a non-terminal
  rule (`counter`, bare `log`) appearing twice with rules in between is
  counted twice on purpose and collapsing across a gap would silently change
  packet accounting.
- **`rule_matching_ports` / `rule_matching_addrs` / `rule_matching_addrs6`** —
  port the anonymous-set builders (`tcp dport { 80, 443 }`,
  `ip saddr { a, b }`). Without them the only path to a braced set literal was
  hand-building `match_raw`, which `rule_validate` deliberately does not
  inspect (ADR-0004) — so the ergonomic path was missing and the surviving one
  was the unvalidated one.

  **Deliberate deviation from Rust:** `Rule::matching_addrs` filtered invalid
  addresses out and logged a warning, keeping the rest. In a deny rule that
  fails **open** — the dropped address stops being denied and nothing in the
  return value says so. These return `Err(ERR_INVALID_RULE)` on the first bad
  element and leave the rule **unmodified**; every input is checked before any
  match is pushed, so a rejected call cannot leave a half-built rule behind.
- **`find_rules_by_comment(family, table, prefix)` +
  `parse_rules_with_handles(raw, prefix)`** (`diff.cyr`) and
  **`list_table_with_handles(family, table)`** (`apply.cyr`) — port the
  comment-keyed live-rule lookup. `diff.cyr` already parsed handles but keyed
  only on rule *body*, so nothing could produce the handle that
  `add_rule_after_live` / `delete_rule_live` take from a rule's comment. The
  needle is `comment "PREFIX` — the opening quote is part of it, so a prefix
  cannot match inside another rule's operand text.
  `parse_rules_with_handles` is pure, so it is testable against captured nft
  output without root.
- **`pe_agent_ids(pe)`** — ports `PolicyEngine::agent_ids`. Reconstructible
  from `pe_agents` + `ap_agent_id`, added for parity.
- **12 benchmarks, 31 → 43.** The Cyrius suite was not a superset of Rust's:
  it added validator micro-benches but had dropped **every scale benchmark** —
  precisely the ones that catch algorithmic regressions, which
  `bench-regression.sh` therefore could not gate on. Ported
  `firewall_1000_rules_render` / `_validate`, `engine_100_agents_render` /
  `_validate`, `set_1000_elements_render`, `table_20_defines_render`,
  `deep_protocol_render` / `_validate`, `flowtable_render`,
  `ct_timeout_render`, `quota_rule_render`, `nat_range_render`. Fixtures are
  built once before timing starts, matching the criterion originals.
  `toml_parse_small` is not ported — there is no TOML parser to measure.
- **[`docs/development/port-completeness.md`](docs/development/port-completeness.md)**
  — the audit record: method, per-item disposition, and the verdict that
  `rust-old/` can be deleted.
- **README sections** for container-bridge-with-isolation-groups, GeoIP
  blocking, anonymous-set matches, and dry-run. The first two were the only
  `rust-old/examples/*.rs` without a documented Cyrius equivalent (all four
  APIs were already covered by unit tests, so this was documentation loss, not
  capability loss).
- **35 unit assertions** covering the above, plus 2 integration tests for
  dry-run.

### Notes

- **What stays unported, on purpose:** `config::from_toml` / `to_toml` (full
  TOML struct parsing, deferred to sutra's port); `netns::apply_to_namespace`
  and `NamespaceFirewall::for_agent` (both took agnosys types, dropped at the
  agnosys → agnodrm decomposition); and `mcp::build_allow_rule` /
  `build_deny_rule` / `tool_descriptors` (superseded by the six flat-arg tool
  surface redesigned at 1.6.0). Every one is documented in the audit.
- **All 22 public enums have exact variant parity** — 30 `Match` variants, 13
  `Verdict`, 8 `LogLevel`, 6 each for `Family` / `Hook` / `RejectReason` /
  `Ipv6ExtHdr` / `CmpOp`, and so on. Nothing was quietly dropped.
- **One open item, tracked at the top of
  [`roadmap.md`](docs/development/roadmap.md):** `cyrius deny`,
  `cyrius coverage --min`, and `cyrius doc --check` all exist and none are
  wired into CI, where the Rust `Makefile` ran all three equivalents.
  CLAUDE.md's "minimum 80%+ coverage target" is aspirational until `--min`
  gates it. Not a port gap and it does not block deleting `rust-old/`.

## [1.6.6] — 2026-08-21

**Packaging fix: both `.deps` sidecars claimed `bote-core` ships in the cyrius
stdlib, breaking every consumer's `cyrius deps` on toolchain 6.5.24+.** No source
or API change (383 public fns unchanged); the `dist/*.cyr` bundles differ from
1.6.5 only by their version banner. 664 unit + 16 integration assertions, 31
benches and 5 fuzz drivers stay green; `cyrius deps --verify` clean (74 files).

### Fixed — `dep nein requires 'bote-core' but it is not in the cyrius stdlib`

Downstream symptom, on any consumer resolving nein against cyrius ≥ 6.5.24:

```
error: cannot read <snapshot>/lib/bote-core.cyr
error: dep nein requires 'bote-core' but it is not in the cyrius stdlib
```

`cyrius distlib` omits a fold from the generated sidecar only when the fold's
**basename equals the dep's section name**. The manifest named the section for
the repo (`bote`) while the module is `bote-core`, so the names never matched and
`src/main.cyr`'s `include "lib/bote-core.cyr"` was emitted into **both**
`dist/nein.deps` and `dist/nein-mcp.deps` as a *stdlib leaf* — asserting that a
git-dep bundle ships in the toolchain snapshot.

**The section is now named `[deps.bote-core]`**, matching the module basename.
The repo, tag and commit are untouched: `cyrius.lock` moves one label and nothing
else. Both sidecars lose exactly one line; nothing was added.

⚠ **The defect shipped in 1.6.4 and 1.6.5 and was invisible in both.** Through
cyrius 6.5.23, `_dep_find_stdlib_dir()` returned the consumer's own
half-populated `./lib` as the stdlib for any project carrying a `src/main.cyr` —
and a consumer that declares bote drops `lib/bote-core.cyr` there itself, so the
bad leaf resolved by accident. cyrius 6.5.24/6.5.25 fixed that lookup to consult
the **pinned snapshot**, which is correct and which turned a latent packaging lie
into a hard error everywhere at once. Nothing regressed in 6.5.x — the bug was
always here, and nein's own CI never saw it because a project does not resolve
its own sidecar. Filed from stiva 3.0.17, whose CI failed at `cyrius deps` after
a routine 6.4.78 → 6.5.33 pin move.

⚠ `dist/nein-mcp.deps` carried the same line, so **daimon was affected too** —
not just consumers of the default bundle.

### Changed

- **`docs/development/dependencies.md`** — the `[deps.*]` table row is now
  `bote-core`, with a new section recording why the section is named for the
  module rather than the repo, and why the mismatch stayed hidden for two
  releases. libro's CLAUDE.md quirk #9 documents the identical trap for its thin
  `sigil-mldsa` folds; of nein's five pins, bote was the only mismatch.

## [1.6.5] — 2026-08-21

**Toolchain 6.5.33 + full dependency refresh.** No nein source-logic or API
change (383 public fns unchanged) — the release moves every pin to its current
tag, clears the manifest-pin drift, and absorbs three toolchain behaviour
changes that the CI gates had encoded assumptions about (`cyrius fmt`,
`cyrius capacity`, `cyrius distlib` sidecars). 664 unit + 16 integration
assertions, 31 benches, and 5 fuzz drivers stay green; `cyrius deps --verify`
clean (74 files). The only warning left in a clean build is majra's
long-documented `_sub_new` last-wins dup.

### Changed

- **cyrius pin `6.4.66` → `6.5.33`.** Clears the "manifest-pin: 6.4.66 (drift
  — wrapper is 6.5.33)" warning. Three behaviour changes land with it:
  - `cyrius fmt <file>` now formats **in place** and prints nothing;
    `cyrius fmt --check <file>` reports drift via exit code. Through 6.4.x fmt
    streamed to stdout and `--check` was a no-op, so the CI gate diffed fmt's
    stdout against the committed file. That workaround now flags every file as
    drifted (empty stdout) *and* rewrites the tree as a side effect — the gate
    was rewritten to call `--check` directly.
  - `cyrius capacity --check` follows arch-peer includes the way `cyrius build`
    does, so the false-positive `undefined variable 'SYS_EXIT'` on
    `src/main.cyr`'s exit-syscall epilogue is gone. The CI step dropped its
    `|| true` and is now a real gate.
  - `cyrius distlib` widened `dist/nein.deps` from a computed leaf set to the
    full declared `[deps].stdlib` list (32 entries, was 3). See **Breaking**.
- **Dependency refresh — every git dep to its latest tag:**
  - **libro `2.8.2` → `2.8.8`**
  - **majra `2.5.1` → `2.6.7`**
  - **bote `3.1.4` → `3.3.2`** — nein's consumed `jsonx` / dispatcher /
    `ToolAnnotations` surface is unchanged, so `src/lib/mcp.cyr` needed no
    edits; the six MCP tool descriptors and their annotations are byte-identical.
  - **sigil `3.12.1` → `3.12.9`** — `src/lib/sign.cyr`'s ed25519 / sha256 / hex
    surface unchanged.
  - **patra `1.13.9`** (was 1.12.12) — transitive only; nein calls no patra
    symbol directly.
- **sakshi is no longer a git dep.** Through 1.6.4 it resolved transitively at
  tag 2.4.6 via libro; libro 2.8.8 no longer pulls it that way, so sakshi now
  resolves purely from the declared `[deps].stdlib` list against the 6.5.33
  toolchain snapshot. `cyrius.lock` goes 57 → 74 files locked, 6 → 5
  commit-pinned. The structured-tracing surface nein calls is unchanged.
- **`cyrius.cyml` — comments removed from inside the `[deps].stdlib` array.**
  The `.cyml` parser scans `#` comment text for quoted tokens and
  `[section.name]` headers and mis-resolves deps when it finds them inside an
  array. The rationale those comments carried (and the per-git-dep rationale
  blocks, condensed to pointers) now lives in
  [`docs/development/dependencies.md`](docs/development/dependencies.md).
- **Reformatted under the 6.5.x formatter** — `src/lib/{bridge,diff,nat,rule}.cyr`,
  `tests/nein.tcyr`, `tests/integration/apply_smoke.tcyr`. Whitespace only:
  continuation lines in wrapped call/signature/condition expressions now indent
  by two columns instead of aligning to the statement. No token changes.
- **CI fmt gate now covers `tests/integration/*.tcyr`** — the old glob list
  omitted it, which is why `apply_smoke.tcyr` carried un-normalized
  continuation indents until this release.
- **`dist/nein.cyr` + `dist/nein-mcp.cyr` regenerated at 1.6.5** — version
  banner plus the formatter's continuation indents; no `[lib]` body change.
- **Release workflow gates both dist bundles, not just the default one.**
  `dist/nein-mcp.cyr` shipped at 1.6.2, but `release.yml` only ever
  regenerated, staleness-checked, and attached `dist/nein.cyr` — a tag could
  ship a stale MCP bundle to daimon. Now both are regenerated
  (`cyrius distlib` + `cyrius distlib mcp`), both are diffed against their
  committed copies, and both are attached as release assets. The
  **`.deps` sidecars are gated too** — 6.5.x rewrote them (see Breaking
  below), and a stale sidecar breaks a consumer's `cyrius deps` exactly as
  hard as a stale bundle while being much easier to miss.
- **Release workflow runs `cyrius lib sync` before `cyrius deps`.** ci.yml has
  always done this — Cyrius doesn't auto-resolve stdlib, so the declared
  subset must land in `./lib/` before the git-dep bundles can resolve against
  it — but release.yml went straight to `cyrius deps`. Also dropped a
  `cyrius distlib || true` that masked generation failures, and a
  `sha256sum … 2>/dev/null` that would have silently produced a short
  `SHA256SUMS` if an asset were missing.
- **Rust-era scripts rewritten for Cyrius.** Both had been dead since the
  port and would have failed on first use:
  - `scripts/version-bump.sh` `sed`-ed a `Cargo.toml` that no longer exists
    and ran `cargo check`. Now moves `VERSION`, regenerates both dist bundles
    (they bake a version banner), and reports what the bump still owes —
    CHANGELOG entry, roadmap refresh recency, docs still naming the outgoing
    version. `--check` reports without writing.
  - `scripts/bench-track.sh` ran `cargo bench` against criterion and wrote
    `benchmarks/history.tsv`. Now runs `cyrius bench` and appends a baseline
    to `docs/benchmarks/history.csv` — the record `bench-regression.sh`
    actually gates against, which until now had to be appended by hand.
    Adds `--dry-run` and a `--compare` that diffs the last two baselines.
- **Rust-era `benchmarks/` moved to `rust-old/benchmarks/`.** 975 files of
  criterion output (raw runs 0.22.3 → 0.90.0, `history.tsv`, and a copied
  `target/criterion` tree) that nothing had written to since the port. Moved
  rather than deleted — the Rust era is preserved under `rust-old/` by
  convention, and the data is intact. The live record is
  `docs/benchmarks/history.csv`; the repo root now matches the layout
  CLAUDE.md documents.

### Breaking

- **`dist/nein.deps` widened.** Consumers of `dist/nein.cyr` that declared a
  narrower `[deps].stdlib` will now see `cyrius deps` demand the full list:
  `string`, `fmt`, `alloc`, `vec`, `str`, `syscalls`, `io`, `args`, `assert`,
  `tagged`, `result`, `hashmap`, `bayan`, `process`, `bench`, `fnptr`,
  `callback`, `freelist`, `fs`, `net`, `regex`, `chrono`, `sakshi`, `ct`,
  `keccak`, `random`, `slice`, `thread`, `thread_local`, `sync`, `atomic`.
  `dist/nein-mcp.deps` likewise gains 11 entries on top of `bote-core`.

  *Migration:* every added name is a stdlib module, so widening the consumer's
  `[deps].stdlib` to match and re-running `cyrius lib sync` is the whole fix —
  no new git deps, no source change. This is a `cyrius distlib` output change,
  not a change in what `dist/nein.cyr` actually references.

### Performance

- **Static data in the built binary: 13,402,240 → 802,496 bytes** (−94%,
  16.7×), measured by the `large static data` build warning under
  `CYRIUS_DCE=1`. Falls out of the toolchain + sigil/libro/patra refresh; no
  nein source change contributed.
- **Benchmark harness overhead removed.** Every micro-benchmark previously sat
  at a ~1.4 µs floor regardless of the work it measured
  (`validate_family` 1.454 µs, `nein_err` 1.399 µs, `nein_ok` 1.432 µs — a
  constant, not a cost). Under 6.5.33 the floor is gone and the same benches
  report 55 ns / 16 ns / 15 ns. Real-work benches moved only marginally
  (`engine_10_agents_render` 246.5 → 253.6 µs, `bridge_render` 29.5 →
  29.3 µs), confirming the delta was measurement overhead rather than a nein
  speedup. **No code got faster — the ruler got accurate.** A fresh 1.6.5
  baseline is recorded in `docs/benchmarks/history.csv`; the 1.1.2 baseline it
  replaces was inflated by the same floor.

### Added

- **[`docs/development/dependencies.md`](docs/development/dependencies.md)** —
  prose home for the `[deps]` rationale: build sequence, why each stdlib module
  is declared, why the order matters, why sigil and patra carry top-level git
  pins, and what was dropped (agnosys, the vendored bote-core).

## [1.6.4] — 2026-07-17

**Banks the upstream bare-error-enum repairs.** bote and libro both
namespaced the `ERR_*` enums that shared bare tokens, so nein's last two
benign duplicate-symbol warnings (`ERR_JSON` / `ERR_IO`, libro↔bote-core) are
now fixed *at the source on both sides* rather than merely avoided by include
order. No nein source or API change (383 public fns); the only warning left in
a clean build is majra's long-documented `_sub_new` last-wins dup. 664 unit +
16 integration assertions, 31 benches (no regressions), 5 fuzz drivers green;
`cyrius deps --verify` clean.

### Changed

- **bote `3.1.2` → `3.1.4`.** 3.1.3 namespaced `BoteErrTag` `ERR_* →
  BOTE_ERR_*` (13 tags); 3.1.4 bumped bote's own `[deps.libro]` to 2.8.2 and
  realigned its tag↔lock. Same cyrius 6.4.66 pin, identical wire contract —
  numeric error values and JSON-RPC code mapping unchanged, so nein's consumed
  `jsonx` / dispatcher / `ToolAnnotations` surface needs no edits.
- **libro `2.8.1` → `2.8.2`.** Namespaced `LibroErr` `ERR_* → LIBRO_ERR_*`
  (13 constants, `LIBRO_ERR_IO=3` …) and moved its internal deps to sigil
  3.12.1 / patra 1.12.12 under the 6.4.66 pin — matching nein's own top-level
  `[deps.sigil]` / `[deps.patra]` pins, so nothing else in nein's dep set
  shifts (majra 2.5.1, sigil 3.12.1, patra 1.12.12, sakshi 2.4.6 unchanged).
- **`dist/nein.cyr` + `dist/nein-mcp.cyr` regenerated at 1.6.4** (version banner
  only; `[lib]` bodies and the `.deps` sidecars are unchanged).

## [1.6.3] — 2026-07-17

**Toolchain 6.4.66 + full dependency refresh.** No nein source or API change
(383 public fns unchanged) — the release moves every pin to its current tag,
clears the manifest-pin drift, and (the one structural change) reworks how
nein resolves sigil so libro 2.8.x's thinned sigil surface stops colliding
with the full bundle. 664 unit + 16 integration assertions, 31 benches (no
regressions), and 5 fuzz drivers stay green; `cyrius deps --verify` clean
(56 files).

### Changed

- **cyrius pin `6.3.45` → `6.4.66`.** Clears the "manifest-pin: 6.3.45 (drift
  — wrapper is 6.4.66)" warning. The 6.4.x line makes `cyrius lib sync`
  default to the declared `[deps].stdlib` subset (`--full` for the whole
  snapshot), adds a lib-freshness shadow check (6.4.63) that surfaces
  registry-lag, and re-subsets per-profile distlib `.deps` sidecars. nein's
  build, type-check, and aarch64 cross-build all pass clean under the new pin.
- **Dependency refresh — every git dep to its latest tag:**
  - **libro `2.7.10` → `2.8.1`** — banks the `patrastore_append` bound-INSERT
    fix (a `'` in an audit field no longer silently drops the row). 2.8.0 also
    *thinned* libro's sigil surface into per-primitive sub-bundles, which
    forced the sigil rework below.
  - **majra `2.5.0` → `2.5.1`** — dist body byte-identical (banner restamp);
    toolchain/dep refresh only.
  - **bote `3.0.0` → `3.1.2`** — no bote logic change, a toolchain + dependency
    refresh. nein's consumed `jsonx` / dispatcher / `ToolAnnotations` surface
    is unchanged, so `src/lib/mcp.cyr` needed no edits.
  - **sigil `3.9.8` → `3.12.1`** — banks 3.9.9's crypto-bank thread-local slot
    fix (slot 0 → 8): slot 0 collided with patra's SQL scratch, corrupting
    banked crypto state in any process that links *both* — which nein does
    (patra via libro's audit store + sigil via `src/lib/sign.cyr`). Defense in
    depth for the 1.6.1 Ed25519 signing path.
  - **patra `1.12.7` → `1.12.12`** — banks the SQL-quote escaping fix; matches
    the 6.4.66 snapshot so no shadow-lib warning fires.
  - **sakshi `2.4.3` → `2.4.6`** — arrives via bote's pin; custom headers +
    W3C 128-bit trace-id.
- **sigil moved from `[deps]` stdlib to an explicit `[deps.sigil]` full-bundle
  pin** (`dist/sigil.cyr` @ 3.12.1), mirroring bote 3.1.2. libro 2.8.x's `.deps`
  sidecar now vendors thin sigil sub-bundles (`sigil-mldsa` + `sha_ni` +
  `sha256` + `hex`) transitively; layered under the full stdlib sigil bundle
  they redefined every sha/hex/ed25519 fn (**226 duplicate-fn last-wins
  warnings**). The top-level pin wins over the transitive thin bundles and
  reaches the latest self-contained bundle (the stdlib registry lags). nein's
  whole sigil surface is `sign.cyr`'s ed25519 + sha256 + hex; bote-core uses no
  sigil crypto. An explicit `[deps.patra]` pin was added for the same reason —
  keep the transitive audit dep current and snapshot-matched. The build is now
  clean but for three pre-existing, benign upstream "last-definition-wins"
  warnings (libro↔bote-core `ERR_JSON`/`ERR_IO`, majra `_sub_new`).
- **`dist/nein.cyr` + `dist/nein-mcp.cyr` regenerated at 1.6.3** (version banner
  only — the `[lib]` module bodies are unchanged).

## [1.6.2] — 2026-07-04

**nein's half of the daimon firewall-MCP joint ship:** a consumable bundle
+ a host-friendly dispatch adapter so a host (daimon) can mount nein's
firewall tools. The daimon-side PR (`[deps.nein]` + registration + gate
wiring to daimon's agent identity) lands separately in daimon's repo.

### Added

- **`[lib.mcp]` bundle profile → `dist/nein-mcp.cyr`.** `cyrius distlib mcp`
  emits nein's core + `sign` + `mcp` as one bundle for hosts that want the
  firewall + signing surface. It leaves bote (`jsonx` / dispatcher /
  annotations) and sigil (`ed25519` / `hex` / `sha256`) symbols unresolved —
  the consumer supplies them (per `dist/nein-mcp.deps`: `thread`,
  `thread_local`, `sigil`, `bote-core`), exactly as bote's `[lib.core]`
  leaves its stdlib. The default `dist/nein.cyr` stays bote/sigil-free.
- **Daimon-friendly dispatch adapter (`src/lib/mcp.cyr`).** For hosts that
  route MCP calls by name (daimon's `mcp_dispatch_builtin` model) instead of
  a bote `Dispatcher`: `nein_mcp_dispatch(name, args, claims)` routes to the
  right handler (or an "unknown tool" envelope); `nein_mcp_set_gate(gate_fp)`
  installs the access-control gate without a dispatcher. A single-source
  tool table — `nein_tool_count` / `nein_tool_name` / `nein_tool_desc` /
  `nein_tool_read_only` / `nein_tool_admin` — drives both this path and the
  bote-`Dispatcher` `nein_tools_register` path, so names/descriptions/
  classification never drift. Public fn surface 376 → 383.
- **Integration guide** ([`docs/guides/mcp-host-integration.md`](docs/guides/mcp-host-integration.md))
  and a **bundle-consumability guard** (`tests/integration/mcp_consume_smoke.tcyr`,
  10 assertions) that supplies bote+sigil, consumes `dist/nein-mcp.cyr`, and
  drives the tools + signing through it — failing CI if the `[lib.mcp]`
  bundle drifts. CI dist-staleness now checks both `dist/nein.cyr` and
  `dist/nein-mcp.cyr`. Unit suite **652 → 664**.

## [1.6.1] — 2026-07-04

**Signed rulesets + daimon MCP setup, and a real git-dep migration.**

### Added

- **`src/lib/sign.cyr` — Ed25519-signed rulesets.** A stored ruleset can
  carry an Ed25519 signature (via [sigil](https://github.com/MacCracken/sigil))
  so a verifier (aegis) detects at-rest tampering before applying. The
  signed message is the rendered nft **body bytes only** — render once, sign
  the bytes, apply the same bytes; the envelope's carried pubkey is never the
  trust root (verification uses the caller-supplied key and rejects a
  mismatch). API: `sign_ruleset(fw, sk, keyid)` / `sign_ruleset_body`,
  `verify_ruleset(signed, pubkey)` / `_hex`, `parse_signed_ruleset` +
  accessors, `apply_signed_ruleset(signed, pubkey)` / `_hex` (fail-closed —
  verify or never touch nft), `sign_keygen`. `.nftsig` envelope: `nein-sig:`
  header block (alg, keyid, pubkey, sha256 digest, sig) + verbatim body.
  6 additive `NEIN_ERR_SIG_*` codes (8–13; values 1–7 unchanged). 18 tests:
  round-trip, wrong-key mismatch, **tamper → bad-signature**, fail-closed apply.
- **daimon MCP setup (`src/lib/mcp.cyr`).** All 6 tools now carry bote
  `ToolAnnotations` (read-only vs destructive) and profile tags
  (`firewall` / `firewall_admin`) so a host filters/gates them by
  side-effect. `nein_tools_register_gated(dispatcher, gate_fp)` adds a host
  access-control seam — `fn(tool_name, claims) -> 1 permit / 0 deny`
  consulted by every handler (fail-closed, claims-ready but not
  claims-dependent, since bote's `claims` is a reserved 0 today). Public
  `nein_mcp_ok` / `nein_mcp_err` envelope helpers for daimon to reuse.
  10 tests. Public fn surface 361 → 376.

### Changed

- **Dep model: retired vendoring, adopted git deps** (matches daimon). bote
  MCP core + sigil are now `[deps.*]` git bundles, not vendored files —
  `src/vendor/` removed. The 1.6.0 "resolver bug" was a wrong diagnosis:
  Cyrius does **not** auto-resolve deps (supply-chain safety — you declare
  every module). The build sequence is explicit: `cyrius lib sync` copies the
  declared `[deps] stdlib` subset from the pinned snapshot into `./lib/`,
  **then** `cyrius deps` clones the git bundles. Added `[deps.libro]` /
  `[deps.majra]` / `[deps.bote]` (dist/bote-core.cyr) and the transitive
  stdlib the graph needs (`ct, keccak, random, slice, thread, thread_local,
  sync, atomic, result`, + `sigil`) — the minimal transport-free set, no
  `ws_server` / `tls` / `sandhi`. CI gained a `cyrius lib sync`
  step before `cyrius deps`; new `cyrius.lock` pins the git-dep hashes. `vet`
  is clean (0 untrusted — git-dep bundles are trusted). `sign.cyr` and
  `mcp.cyr` stay out of `[lib]`, so `dist/nein.cyr` remains self-contained.
  Suite **624 → 652**.

## [1.6.0] — 2026-07-03

**MCP surface — nein tools over bote's core.** A new `mcp` module exposes
nein's firewall operations as Model Context Protocol tools so an agent host
can drive nein through [bote](https://github.com/MacCracken/bote)'s
Dispatcher / ToolRegistry. nein owns no transport: the consuming binary
builds the dispatcher + a transport, then calls `nein_tools_register(d)`.

### Added

- **`src/lib/mcp.cyr` — 6 MCP tools.** `nein_status` (table/rule summary),
  `nein_allow` / `nein_deny` (add an accept/drop rule to the live ruleset),
  `nein_validate` (validate a port-rule request without applying),
  `nein_list` (live rules, optionally filtered by table/chain, as JSON),
  and `nein_diff` (preview the nft ops to converge the live ruleset onto a
  target rule set — no apply). Handlers follow bote's 2.0 ABI
  (`fn(args, claims) -> result_cstr`), read args with `jsonx_*`, and return
  injection-safe `{"content":[...],"isError":bool}` envelopes — every
  string field runs through `validate_identifier` / `validate_addr` and
  JSON escaping (`_json_emit_escaped`). `nein_tools_register(dispatcher)`
  mounts all six. 23 new assertions (`test_mcp`): envelope shape, every
  `nein_validate` decision path incl. injection rejection, `nein_diff`
  array parsing, and registration. Suite **601 → 624**.
- **Vendored bote-core bundle** at `src/vendor/bote-core.cyr` (bote 3.0.0,
  transport-free core profile) + `bayan` added to `[deps] stdlib`.

### Changed

- bote is **vendored**, not wired as a `[deps.bote]` git dep. `cyrius deps`
  recursively resolves bote's manifest git-deps (libro / majra / patra /
  sigil) for a self-contained core-bundle consumer instead of honoring the
  bundle's `.deps` sidecar (`hashmap` + `bayan`); that resolution fails
  (`dep libro requires 'ct' … not in the cyrius stdlib`) and blocks the
  build. Vendoring the self-contained bundle sidesteps it. See
  `src/vendor/README.md`; filed upstream on bote's roadmap. Restore the git dep
  once fixed. `src/lib/mcp.cyr` is intentionally **not** in `[lib]`, so the
  `dist/nein.cyr` consumer bundle stays self-contained (bote-free).

### Breaking

- **`NeinError::ERR_PARSE` renamed to `NEIN_ERR_PARSE`** (numeric value
  unchanged: **6**). bote's `BoteErrTag` defines a bare `ERR_PARSE` (=4);
  under Cyrius single-pass include the later definition would clobber
  nein's value ("last definition wins"). The `NEIN_ERR_` prefix — as with
  `NEIN_ERR_PERMISSION_DENIED` / `NEIN_ERR_IO` at 1.5.3 — keeps nein's value
  fixed and the `nein_err_code()` contract intact.
  **Migration:** replace `ERR_PARSE` with `NEIN_ERR_PARSE`. The code value
  (6) returned by `nein_err_code()` is unchanged, so any consumer keying on
  the number needs no change.

## [1.5.5] — 2026-07-03

Toolchain bump and a block-stack buffer fix in the ruleset parsers.
nein carries no git dependencies since the agnosys drop in 1.5.4, so
the `[deps] stdlib` snapshot rides the compiler pin — updating the
pin updates the dependency surface.

### Security

- **Out-of-bounds stack write in the live-ruleset parsers.**
  `diff_parse_live` (`src/lib/diff.cyr`) and `_parse_ruleset`
  (`src/lib/inspect.cyr`) declared their block-nesting stack as
  `var …_stack[16]` — 16 **bytes**, i.e. 2 i64 slots — but index it
  as `&stack + bs_depth * 8` with `bs_depth` guarded `< 15`, i.e. a
  16-**slot** (128-byte) stack. Any nested ruleset (`table → chain`,
  depth ≥ 2 — the shape of all real `nft list ruleset` output) wrote
  a `BLOCK_*` enum value one slot past the buffer, over an adjacent
  stack variable. In `diff_parse_live` the clobbered slot was the
  `current_chain` cstring pointer, so every parsed rule got a bogus
  chain pointer (`BLOCK_CHAIN` = 2) and a later `streq` dereferenced
  address `2` → SIGSEGV. In `_parse_ruleset` the corruption was
  silent (only an integer rule count is returned). Impact was
  stack-layout-dependent — latent since the diff module shipped
  (1.5.0). Fix: size both buffers to `[128]` (16 i64 slots).

### Changed

- `cyrius.cyml`: `cyrius = "6.2.11"` → `cyrius = "6.3.45"` (latest).
- `dist/nein.cyr`: regenerated with `cyrius distlib` against the
  6.3.45 stdlib snapshot.

## [1.5.4] — 2026-06-19

**Dropped `[deps.agnosys]` (agnosys → agnodrm decomposition).** nein's *source*
never called an agnosys symbol — `src/lib/error.cyr` defines its own `NeinError`
enum (the permission/io members deliberately prefixed `NEIN_ERR_*` to avoid the
agnosys-core `ERR_PERMISSION_DENIED` / `ERR_IO` collision), and the netns
apply-side is invoked by the integrator against the kernel-interface lib directly
(`src/lib/netns.cyr`). The only agnosys touch was the **test suite**, which
referenced agnosys-core's bare `ERR_PERMISSION_DENIED` / `ERR_IO` for its
nonzero/distinctness checks — repointed those to nein's own `NEIN_ERR_*` (enum
values + `nein_err_code()` contract unchanged). Its local `path = "../agnosys"`
also broke when the repo folder was renamed to `../agnodrm`. Removed the dep +
its stale `cyrius.lock` (nein now has no git deps). Verified: `cyrius deps` +
build clean, `tests/nein.tcyr` **601/0**, `apply_smoke` **6/0**.

## [1.5.3] — 2026-06-15

Toolchain bump. Cyrius compiler `6.1.24` → `6.2.11`; `agnosys`
dependency `1.4.1` → `1.4.3`.

### Changed

- `cyrius.cyml`: `cyrius = "6.2.11"`, `agnosys.tag = "1.4.3"`.
- `cyrius.cyml`: dropped `json` / `toml` from `[deps] stdlib` — the
  6.2.11 stdlib snapshot no longer ships those modules, and nein never
  used them (config.cyr does its own value parsing). They were dead
  deps that broke `cyrius deps` on a clean install.

### Fixed

- `error.cyr`: renamed `ERR_PERMISSION_DENIED` → `NEIN_ERR_PERMISSION_DENIED`
  and `ERR_IO` → `NEIN_ERR_IO` (numeric values unchanged: 5 and 7).
  agnosys 1.4.3's `SysError` enum now defines `ERR_PERMISSION_DENIED`
  and `ERR_IO`, colliding with `NeinError`. The duplicate symbols
  failed the type-check CI gate and were a latent "last definition
  wins" bug (include order decided the resolved value). The
  consumer-facing `nein_err_code()` contract is unchanged.

## [1.5.2] — 2026-06-10

Toolchain bump. Cyrius compiler `5.10.44` → `6.1.24`; `agnosys`
dependency `1.2.5` → `1.4.1`. No source changes.

### Changed

- `cyrius.cyml`: `cyrius = "6.1.24"`, `agnosys.tag = "1.4.1"`.
- CI/release toolchain install migrated to the upstream
  `scripts/install.sh` installer (keyed on the `cyrius.cyml` pin),
  replacing the pre-6.x hand-rolled tarball extraction that copied
  `bin/cc5` — renamed to `cycc` in the 6.x toolchain. Matches the
  patra / bote / agnosys 6.x convention.
- CI aarch64 cross-build now probes `cycc_aarch64` (was the stale
  `cc5_aarch64`, which 6.x renamed — the step had been silently
  skipping).

## [1.5.1] — 2026-05-11

Toolchain bump. Cyrius compiler `5.10.34` → `5.10.44`; `agnosys`
dependency `1.2.4` → `1.2.5`. No source changes.

### Changed

- `cyrius.cyml`: `cyrius = "5.10.44"`, `agnosys.tag = "1.2.5"`.

## [1.5.0] — 2026-05-10

Live-rule diff + idempotent apply. New `src/lib/diff.cyr` module
computes the minimal nft operations to converge a live ruleset onto a
target firewall plan, and applies them atomically via a single
`nft -f -` invocation. 601/601 tests pass (was 585 — 16 new diff
assertions); api-surface grew by 10 fns.

### Added

- **`src/lib/diff.cyr`** — new module. Public API:
  - **`diff_parse_live(raw_str: Str): i64`** — parses `nft list ruleset -a`
    output into a Vec of `LiveRule` tuples `(family, table, chain, body,
    handle)`. Reuses the v1.4.0 `_classify_block_open` + block-nesting
    tracker. Strips `# handle N` suffix from rule bodies.
  - **`diff_target_rules(fw: i64): i64`** — walks a `Firewall` and
    yields the same Vec shape (handle=0, body comes from `rule_render`
    converted to cstring).
  - **`diff_compute(target_fw: i64, live_raw: Str): i64`** — symmetric
    diff by (family, table, chain, body) byte-equality. Returns
    `Vec<cstring>` of nft commands (`add rule …\n` for target-not-in-live,
    `delete rule … handle N\n` for live-not-in-target).
  - **`diff_apply(ops: i64): i64`** — concatenates the op vec into a
    single `nft -f -` invocation (atomic per kernel semantics).
  - **`nein_diff(target_fw: i64): i64`** — convenience: list_ruleset +
    diff_compute + diff_apply; returns `Ok(applied_ops_vec)` or `Err`.
  - **`LiveRule` accessors**: `live_rule_family` / `live_rule_table` /
    `live_rule_chain` / `live_rule_body` / `live_rule_handle`.
- **16 new test assertions** in `tests/nein.tcyr` covering: handle
  extraction, family/table/chain/body fields, empty-diff on identical
  inputs, add-op generation for target-only rules, delete-op
  generation for live-only rules, all-deletes on empty target,
  `_strip_handle_suffix` edge cases.
- **`dist/nein.cyr`** now bundles diff.cyr; api-surface snapshot grew
  to 360 fns (+10 from diff module).

### Changed

- Conservative-match design: byte-equality on rule bodies. Drift in
  whitespace or operand ordering produces a delete+add pair instead
  of a no-op — verbose but always correct (nft accepts duplicates,
  rejects invalid deletes; both surface as `ERR_NFT_FAILED`).
- Threat model + capability-map + README + doc-health refreshed for
  diff module + v1.5.0 baseline.

### Deferred (with rationale)

- **Doctest pass** — `cyrius doctest` returns "0 passed, 0 failed
  (0 total doc tests)" on any input format we tried (`///` Rust-style,
  `# Example:` cyrius-stdlib style). The tool exists but the
  convention isn't documented or implemented. Tracked upstream;
  re-evaluate when cyrius docs publish the doctest format.
- **Packed Result on hot paths** — re-measured: validators run
  ~500ns–1µs, dominated by string scanning, not the 16-byte
  Result alloc. Eliminating the alloc saves ~100-200ns at most,
  not enough to justify breaking every `is_err_result` /
  `payload` caller across 18 modules and 350+ public fns.
  Permanently parked unless a future hot path emerges (sutra's
  bulk apply playbooks might surface one).
- **Block creation in diff** — v1.5.0 emits add/delete rule
  operations only; table/chain create/delete is not computed.
  Tables and chains are assumed pre-existing with the right
  shapes. Future revision can extend if a consumer needs full
  schema reconciliation.

## [1.4.0] — 2026-05-10

Apply-layer hardening minor. Closes threat-model T-3 (PATH-injection
race), hardens the inspect parser against real-shape `nft list ruleset`
output, scaffolds an integration test harness for the apply path.
585/585 tests pass (was 580 — 5 new parser tests); api-surface grew
by 2 fns (`nein_nft_path`, `nein_set_nft_path`).

### Added

- **`nein_set_nft_path(path: cstring): i64`** — runtime override for the
  `nft` binary path. Validates absolute (must start with `/`), length
  (≤ 256 bytes), non-null. Default `/usr/sbin/nft`; override on systems
  with nft elsewhere (Alpine, Void, embedded).
- **`nein_nft_path(): cstring`** — read-back accessor.
- **`tests/integration/apply_smoke.tcyr`** — apply-layer integration
  scaffold. 6 assertions covering: default path value, valid override,
  relative-path rejection, null-path rejection, apply outcome
  classification (Ok / ERR_PERMISSION_DENIED / ERR_NFT_FAILED — all
  three are valid on different host policy), `_parse_ruleset` against
  representative real-shape nft output with handle annotations.
  Designed to run anywhere; live-apply assertions fall through the
  permission-denied class on non-permissive hosts.
- **CI `Integration tests` step** — runs `cyrius test tests/integration/*.tcyr`
  unconditionally; the test classifier handles whether root + nft are
  available. To exercise the live-apply path explicitly, set
  `NEIN_INTEGRATION=1` and wrap with `sudo unshare -n` to isolate in a
  fresh netns.

### Changed

- **Threat model T-3 closed at the multi-path-race level.** The pre-v1.4.0
  `/usr/sbin/nft` → `/sbin/nft` → `/usr/bin/nft` fallback chain (a soft
  form of PATH consultation) replaced with a **single pinned absolute
  path**. An attacker who could plant a binary at `/usr/sbin/nft` no
  longer wins the race against a separately-installed nft at
  `/sbin/nft` — the operator chooses which path to trust.
- **`_parse_ruleset` block-nesting tracker.** The inspect-layer rule
  counter now tracks `{`/`}` nesting and the block kind at each level.
  Lines inside `set` / `map` / `flowtable` / `ct timeout` blocks are
  NOT counted as rules (previously `flags interval;` / `elements = …;` /
  `devices = …;` all spuriously incremented the count). New
  `_classify_block_open` helper. Comment / handle-annotation lines
  (`# handle N`) inside chains are also skipped.
- **Threat model + capability map + README + doc-health** refreshed to
  reflect the v1.4.0 changes. The capability-map's subprocess section
  rewrites from "three paths tried in order" to "single pinned path,
  configurable".

### Deferred (with rationale)

- **`nein diff <target>`** — live-rule diffing was scoped for v1.4.0
  but is a significant new module (parse target plan + parse live
  ruleset + compute minimal add/delete set + render incremental nft
  commands). Roughly 200+ LOC plus a fresh test surface. Defer to
  **v1.5.0** so v1.4.0 ships the hardening + scaffold cleanly.
- **Packed Result on hot paths** — still no measured win on the
  validator bracket. Re-evaluate after live-rule diffing lands (which
  may surface heap-alloc pressure on a hotter path).
- **Doctest pass** — still no `///` comments. Folds into v1.5.0's docs
  pass once the diffing API stabilizes (any new doctest examples want
  the diff surface to be stable first).

## [1.3.0] — 2026-05-10

Validation-depth minor. Fuzz harness expanded from one monolithic file
to five per-target drivers under `fuzz/`. Idiom adoption audited and
documented. 580/580 tests pass on both arches; all five fuzz drivers
exit clean; zero CI gate regressions.

### Added

- **Per-target fuzz drivers under `fuzz/`** (split from
  `tests/nein.fcyr`):
  - `fuzz/validate.fcyr` — 8 validators against ~30 inputs (valid, empty,
    injection-bearing, length-boundary, high-bit bytes, embedded NULs,
    256-byte fills with varied content)
  - `fuzz/config_parse.fcyr` — 16 enum dispatchers against ~50 inputs
    (valid for each closed set + invalid + adversarial + length-boundary)
  - `fuzz/rule.fcyr` — match constructors + `rule_render` +
    `rule_validate` with fuzzed strings in addr/iface/comment/raw/jump
    positions, plus stacked-match composition
  - `fuzz/nat.fcyr` — DNAT/SNAT/masquerade/redirect/DnatRange across
    addr + comment + iface positions, plus the convenience constructors
  - `fuzz/firewall.fcyr` — full firewall composition (table→chain→rule),
    plus PolicyEngine, GeoIP blocklist, BridgeFirewall, and
    NamespaceFirewall flows
- **CI `Fuzz` step** uses `cyrius fuzz` for auto-discovery — adding a
  new `fuzz/*.fcyr` file picks it up automatically; crash attribution
  is by harness name; CI summary line surfaces pass/fail counts.

### Changed

- **CI fmt/lint loops** now scan `fuzz/*.fcyr` instead of
  `tests/*.fcyr`. fmt is gated; lint is gated on `src/` + `fuzz/`,
  informational on `tests/` (test fixtures legitimately have long
  lines).
- **`docs/architecture/overview.md`** — new "Rendering Idioms" section
  documenting `str_builder`-over-manual-buffer and vec-of-pointers
  patterns. Includes the per-module `str_builder_*` call-count audit
  and the three legitimate `var buf[N]` exceptions in apply.cyr +
  rule.cyr.

### Removed

- `tests/nein.fcyr` (monolithic smoke harness) — replaced by the five
  per-target drivers under `fuzz/`.

### Deferred (with rationale)

- **Packed Result on hot paths.** The current `Result` shape is a
  16-byte heap-allocated tagged value (`Ok(v)` / `Err(e)` from stdlib
  `tagged.cyr`). Switching validators to a packed `i64` (high bit =
  err flag, low 63 bits = code) would eliminate the per-call alloc but
  breaks every caller's `is_err_result(res)` / `payload(res)` shape
  (both load through the heap pointer). Without a measured win on the
  validator bench bracket (~1µs today, dominated by string scanning
  not alloc), the migration cost isn't paid for yet. Revisit in v1.4.0
  when the apply-layer integration tests give concrete heap-alloc
  pressure to measure against.
- **Doctest pass.** `cyrius doctest tests/nein.tcyr` runs cleanly
  (`0 passed, 0 failed`) — nein currently ships zero `///` doc-comment
  examples. Adding examples module-by-module is real work and doesn't
  fit v1.3.0's "validation depth" theme. Queued for v1.3.1 if we keep
  patching, otherwise folds into v1.4.0's apply-layer documentation
  pass.

## [1.2.1] — 2026-05-10

Annotation closeout. Type-check coverage extended to every public fn
across all 18 modules. Bundle regenerated; 580/580 tests pass on both
arches; zero type-check warnings; no API surface drift.

### Added

- **Type annotations on the remaining 14 `src/lib/` modules** —
  ~250 fn signatures across chain, table, set, nat, firewall, builder,
  policy, geoip, mesh, bridge, engine, config, netns, inspect. Joins
  the v1.1.2 (validate, error), v1.1.3 (rule, apply) annotation work
  for full coverage. Pattern:
  - `cstring` — names, addresses, interface names, comments, raw
    nftables fragments, set-element strings, country codes
  - `i64` — port numbers, handles, struct/vec pointers (Cyrius
    doesn't distinguish pointer types from integers), enum
    discriminants, flags
  - `Str` — Cyrius value-typed strings (only consumer-facing apply
    fns took this; internally most renders also return `Str`, now
    annotated)
- `nat_dnat_range` signature wrapped to fit the 120-char lint limit
  (only line that needed splitting after annotation expansion)

### Verified

- All 14 modules build clean with `CYRIUS_TYPE_CHECK=1` (zero
  nein-side warnings, filtered against stdlib self-flags and the
  known-tracked `large static data` warning)
- aarch64 cross-build OK
- API-surface snapshot unchanged: 348 public fns, same names + arities
  (annotations don't change either)
- Bench-regression gate: 0 regressions vs v1.1.2 baseline
- `dist/nein.cyr` regenerated (4564 lines; +2 from the wrapped
  signature)

## [1.2.0] — 2026-05-10

First feature minor since the port. Adds the consumer-bundle shape,
the audit-trail story, and the capability map — all patterns the
broader AGNOS ecosystem stabilized on between agnosys 1.0.0 and
1.2.x. 580/580 tests pass; zero nein-side type-check warnings;
binary unchanged on x86_64 (635 KB DCE).

### Added

- **`dist/nein.cyr` bundle.** New `[lib]` section in `cyrius.cyml`
  declares the 18 modules; `cyrius distlib` writes the single-file
  4621-line / 147 KB bundle to `dist/nein.cyr`. Consumers
  (stiva, daimon, aegis, sutra) pull this one file via
  `[deps.nein] modules = ["dist/nein.cyr"]` instead of vendoring
  individual files. CI gate (`Verify dist bundle is in sync`)
  rebuilds + diffs to ensure the committed bundle matches the
  source tree on every PR.
- **Sakshi tracing on `apply.cyr`.** `_run_nft_stdin` and
  `_run_nft_capture` both wrap their fork/pipe/execve sequence
  in a `sakshi_span_enter` / `sakshi_span_exit` pair. Per-step
  failures emit `sakshi_error`; nft exit=0 emits `sakshi_info`;
  nft exit nonzero emits `sakshi_warn`. exit=127 (no executable
  found at any of the three allowlisted nft paths) gets its own
  error message so the operator can distinguish "no nft installed"
  from a real rule-application failure. Audit-trail coverage on
  apply is now end-to-end; CLAUDE.md mandate honored.
- **`docs/development/capability-map.md`** — per-module footprint
  for syscalls, `sys_*` wrappers, subprocess binaries, and
  hard-coded fs paths. Two reading lenses for sandbox-policy
  authors: "rendering-only callers" (zero syscall surface) and
  "apply-layer callers" (9 `sys_*` wrappers, 3 nft paths,
  `CAP_NET_ADMIN`). Pattern lifted from agnosys 1.2.x.
- **`cyrius.lock` and `dist/` now tracked in git.** Both were
  previously gitignored. The lockfile being in-tree turns the CI
  "Verify dep hashes" step from informational-warning to a hard
  gate. The bundle being in-tree means consumers don't run
  `cyrius distlib` themselves.

### Changed

- **`docs/doc-health.md`** — adds capability-map row (✅,
  refreshed in v1.2.0); ledger refresh date bumped.
- **`docs/development/roadmap.md`** — v1.2.0 marked done with
  honest scope notes. The original v1.2.0 plan included a
  "split deps by profile" item; investigation showed nein's
  `netns.cyr` is builder-only (consumers integrate
  `netns_apply_nftables_ruleset` themselves) so the split is
  unnecessary. That item is removed. OTLP audit-emit deferred:
  it would re-pull the agnostik dep dropped in v1.1.1, which
  doesn't pay for itself for a single function (`Span_to_otlp_proto`).
  The annotation pass on the remaining 14 modules carries to
  v1.2.1.

### Deferred

- **OTLP audit-emit hook.** Was scoped for v1.2.0; deferred —
  the only consumer is agnostik 1.2.0's `Span_to_otlp_proto`,
  and re-pulling agnostik for one function regresses the v1.1.1
  cleanup. A nein-side OTLP emitter could be written, but no
  consumer is asking for it yet. Will revisit when
  daimon / aegis actually wire OTLP intake.
- **Annotation pass on remaining 14 `src/lib/` modules.**
  Mechanical work — chain, table, set, nat, firewall, builder,
  policy, geoip, mesh, bridge, engine, config, netns, inspect.
  Now that the cstring/Str/i64 patterns are settled, this is a
  steady-state cleanup that fits v1.2.1.

## [1.1.4] — 2026-05-10

v1.1 minor closeout pass. Prose-doc currency, dead-code audit, clean
build verification. No source-level behavior change.

### Changed

- **`docs/guides/testing.md`** — full Rust→Cyrius rewrite. Was
  entirely cargo-era (cargo test, cargo bench, cargo-tarpaulin,
  cargo-fuzz, `make` targets). Now documents `cyrius test`,
  `cyrius bench`, the `scripts/bench-regression.sh` flow with
  threshold semantics and the `[bench-regression-ack]` bypass,
  `tests/nein.fcyr` fuzz invocation, and the full CI gate
  reproduction recipe.
- **`CONTRIBUTING.md`** — full Rust→Cyrius rewrite. Was Rust 1.89
  MSRV, cargo-deny, cargo-fuzz, cargo-llvm-cov, Makefile targets,
  `#[cfg(test)]` conventions. Now documents the Cyrius 5.10.34
  toolchain install, the reproduce-CI-locally recipe, the new-module
  workflow including `scripts/api-surface.sh update` and
  CHANGELOG/roadmap sync, code style (annotations + lint),
  test/bench/integration policy, and threat-model coupling.
- **`SECURITY.md`** — refreshed for v1.1.x. Removed Rust-era
  references (`cargo audit`, `#[non_exhaustive]`,
  `std::net::IpAddr::parse`, `make fuzz`). Added explicit ties to
  threat-model T-1…T-8 numbering, the v1.1.1 PATH-injection
  allowlist for `/sbin/nft` execve, the v1.1.1 symbol-collision
  audit, the lockfile-pinned dep story, and the type-check arc.
  Supported-versions table refreshed (v1.1.x maintained, v1.0.x
  best-effort, Rust-era ≤ 0.90.0 not maintained).
- **`docs/architecture/overview.md`** — refreshed for v1.1.x.
  Module map updated to the on-disk `src/lib/` layout (no phantom
  `mcp`, all 18 modules present). New data-flow diagram including
  validate → render → apply with the fork/pipe/execve detail. New
  "Type Boundary" section documenting the cstring / Str / i64
  conventions from the v1.1.2 / v1.1.3 annotation passes. ADR table
  cross-referenced to current module surface.

### Verified at closeout

- Full build from clean (`rm -rf build/ lib/` → `cyrius deps` →
  `cyrius build`) passes
- All CI gates green: fmt, lint, vet, type-check, x86_64+aarch64
  build, smoke, 580/580 tests, bench, api-surface snapshot,
  bench-regression
- Dead-code audit: all "dead: …" warnings are unused stdlib
  symbols (Err/None/Some/streq/memeq/atoi/etc), not nein-side
- Downstream consumers surveyed: stiva/sutra repos absent; daimon
  on cyrius 5.7.12 with no nein dep; aegis on cyrius 5.10.0 with
  no nein dep. No breakage downstream because no consumer yet
  imports nein. Integration tracked per consumer's roadmap.

## [1.1.3] — 2026-05-10

Surface-tracking gates + annotation pass on the construction surface +
prose-doc refresh. 580/580 tests pass on both arches; zero nein-side
type-check warnings.

### Added

- **`scripts/api-surface.sh` + `docs/api-surface.snapshot`.** New
  `<module>::<fn>/<arity>` snapshot of nein's 348 public fns across
  `src/main.cyr` + `src/lib/*.cyr`. CI `check` mode diffs current
  against committed snapshot and fails on unexplained adds/removes.
  Intentional API bumps regenerate via `scripts/api-surface.sh update`
  and ride into the same PR. Note: `cyrius_api_surface` upstream
  doesn't yet walk `src/lib/` includes, so this script greps source
  directly while emitting the same shape — drop-in once upstream
  resolves.
- **`scripts/bench-regression.sh` + `docs/benchmarks/history.csv`.**
  Initial baseline (31 benchmarks, captured at v1.1.2 commit) seeded
  the CSV. Gate fires on > 50% (ns-bracket, abs ≥ 50ns) or > 80%
  (µs-bracket, abs ≥ 2µs) slowdown vs the most recent committed row
  per benchmark. `[bench-regression-ack]` in the HEAD commit message
  bypasses the gate for intentional perf trade-offs. Pattern lifted
  from agnostik.
- **Currency check (CHANGELOG + roadmap).** New CI step asserts the
  current `VERSION`'s `## [X.Y.Z] — YYYY-MM-DD` line exists in
  `CHANGELOG.md` with a non-future date, and that the roadmap's
  `Last refresh:` marker is ≤ 90 days old. Catches the "forgot to
  bump the date" class of PR mistake.
- **`docs/doc-health.md`** added to the required-docs check (was
  added in v1.1.2 but the CI check didn't gate it).
- **Type annotations** on the construction surface — ~55 fns:
  - `src/lib/rule.cyr` — all match/verdict constructors carry
    `(arg: cstring|i64): i64` shapes. cstring args: `addr`, `proto`,
    `iface`, `states_str`, `field`/`set_name`, `helper`,
    `flags_str`, `tname`, `name`, `expr`, `chain`, `prefix`. i64
    args: `port`, `rate`/`unit`/`burst`, `val`, `reason`, `code`,
    `id`, `hdr`, `pt`, `count`, `mask`/`op`/`value`, log levels.
  - `src/lib/apply.cyr` — full public surface (15 fns) annotated.
    `apply_ruleset_str` uses `Str` (stdlib `: Str` type) rather than
    `cstring`; everything else uses `cstring` for the
    family/table/chain/rule injection boundary plus `i64` for
    handles.

### Changed

- **`README.md`** — refreshed for v1.1.x baseline. Bumped test count
  (541 → 580) and bench count (30 → 31). Rust-syntax `Match::Raw`
  replaced with prose pointing at ADR-0004. Added `cyrius deps` to
  the build commands. Linked the new `docs/development/threat-model.md`
  alongside `SECURITY.md`. Doc-health row updated: 🟠 → ✅.
- **`CLAUDE.md`** — refreshed for v1.1.x baseline. cc3 → cc5; pinned
  cyrius version + CI gate inventory in the status line. Removed
  `mcp.cyr` from the architecture tree (it doesn't exist; blocked on
  bote per roadmap v2.0.0). Doc-health row updated: 🟠 → ✅.
- **CI required-docs check** now also gates `docs/doc-health.md`,
  `docs/development/roadmap.md`, `docs/development/threat-model.md`.

## [1.1.2] — 2026-05-10

Type-check arc + doc currency. No runtime behavior change; 580/580 tests
pass on x86_64 and aarch64. Type-check gate (`CYRIUS_TYPE_CHECK=1`) now
green with zero nein-side warnings.

### Added

- **`CYRIUS_TYPE_CHECK=1` CI gate**. Routes cyrius build output through
  a tempfile (matches agnostik's $-eats-null-bytes workaround), filters
  stdlib self-flags via `^warning:lib/` and the known-tracked
  `large static data` warning (roadmap v1.3.0 — str_builder audit), and
  fails on any other `^warning:` line.
- **`: cstring` / `: i64` parameter annotations** on `src/lib/validate.cyr`'s
  full surface (8 public validators + 6 private char-class helpers). All
  validators carry `(s: cstring): i64` shapes — the security-critical
  injection surface is now type-checked end-to-end.
- **`: i64` annotations on `src/lib/error.cyr`**. `nein_ok`, `nein_err`,
  `nein_err_code` annotated to match packed-Result conventions.
- **`docs/doc-health.md`** — currency ledger for prose documentation,
  patterned on agnosys/agnostik 1.2.x. Tracks refresh age and traffic-light
  status (✅/🟠/🔴) for top-level docs, architecture, ADRs, development,
  and guides.

### Changed

- **`docs/development/threat-model.md`** — full rewrite. The v1.0.0 file
  was Rust-era prose referencing `std::net::IpAddr::parse()`,
  `cargo audit`, `Firewall::deduplicate()`, and Match::Raw — replaced
  with a Cyrius-era 8-threat model (T-1 syntax injection, T-2
  incremental-apply, T-3 nft PATH injection, T-4 child-process
  hygiene, T-5 rule explosion, T-6 TOML inputs, T-7 symbol-collision
  shadow, T-8 supply chain). Folds in v1.1.1's
  `/usr/sbin/nft`→`/sbin/nft`→`/usr/bin/nft` allowlist and the
  `nein_*`-prefix collision audit.

### Deferred

- `: cstring` / `: Str` annotations on rule.cyr (71 fns, mixed-type
  constructors) and apply.cyr (15 fns, heterogeneous shapes) — too
  sprawling for v1.1.2's patch scope. Queued for v1.1.3.

## [1.1.1] — 2026-05-10

CI gate expansion + portability fixes surfaced by the new gates. All 580
tests pass on x86_64 **and** aarch64. Binary size: 809 KB → 636 KB on
x86_64 (-21%); aarch64 cross-build emits 679 KB.

### Added

- **CI gates** (mirrored from agnosys/agnostik patterns):
  - `cyrius fmt` drift gate (diff against committed source)
  - `cyrius lint` gate on `src/` (fail on `^\s*warn ` lines)
  - `cyrius vet` (include-graph audit)
  - `cyrius capacity --check` (informational — current tool emits
    arch-peer-resolution false-positives, exits 0)
  - aarch64 cross-build step (best-effort; skip with warning if
    `cc5_aarch64` is missing from the toolchain bundle)
  - `CYRIUS_DCE=1` enabled on all builds
  - Security-scan job: `sys_system` calls, hardcoded writes to
    `/etc` / `/bin` / `/sbin` (apply.cyr allowlisted — `/sbin/nft`
    execve is nein's reason to exist), fn-scope buffers ≥ 4 KB (warn)
    / ≥ 64 KB (fail)
- `CYRIUS_NO_WARN_SHADOW_LIB=1` set workflow-wide to silence the
  ./lib/ cwd-shadow note (the resolved deps directory is intentional)

### Fixed

- **aarch64 portability** (`src/lib/apply.cyr`): three call sites
  switched from `syscall(SYS_PIPE, ...)` (x86-only — aarch64 uses
  `SYS_PIPE2`) to the portable `sys_pipe(...)` stdlib wrapper that
  exists in both arch peers. Unblocks aarch64 cross-builds.
- **Symbol-collision shadowing**:
  - `network_policy_new` (`src/lib/policy.cyr`) → `nein_network_policy_new`
    — agnostik 1.2.x introduced a no-arg `network_policy_new` that
    silently shadowed nein's 3-arg version via include order.
  - `err_code` (`src/lib/error.cyr`) → `nein_err_code` — `err_code`
    is now stdlib (lib/syscalls_*.cyr) for errno extraction; nein's
    Result-payload extractor collided.
- **`src/main.cyr`**: stale `cyrius.toml` reference in header comment
  updated to `cyrius.cyml`.
- **`src/lib/{rule,nat,bridge}.cyr`**: continuation-line indent drift
  from the pre-`cyrius fmt` era; now fmt-clean.
- **`tests/nein.tcyr`**: extracted three readability variables
  (`v_bad`, `v_good`, `expected_cm`) to fit the 120-char line limit
  on render-assertion call sites.

### Removed

- **agnostik dependency** — nein never called any agnostik symbol
  (the original 0.97.1 import was speculative). Dropping the dep
  eliminates four cross-crate `err_*` duplicate-fn warnings
  (`err_permission_denied`, `err_invalid_argument`, `err_not_supported`,
  `err_io` are defined in both agnosys-core and agnostik) and removes
  the `trait` stdlib requirement that came in with agnostik's
  OpenTelemetry traits. Cuts ~170 KB from the x86_64 binary.
- `trait` stdlib entry from `cyrius.cyml` (was added briefly for the
  agnostik traits; no longer needed).

## [1.1.0] — 2026-05-10

Toolchain + dependency modernization. No source-level API changes; all 580 tests pass under the new toolchain.

### Changed

- **Cyrius**: 4.5.0 → 5.10.34 (declared in `cyrius.cyml`)
- **agnosys**: 0.97.2 → 1.2.4 — switched to `dist/agnosys-core.cyr` bundle (modules-via-distlib pattern)
- **agnostik**: 0.97.1 → 1.2.1 — switched to `dist/agnostik.cyr` bundle
- **Manifest**: `cyrius.toml` → `cyrius.cyml` with `${file:VERSION}` interpolation, `repository` field, and `output = "build/nein"`
- **Lockfile**: `cyrius.lock` now generated and committed (sha256 per resolved dep)
- **CI workflows**: rewritten against the agnosys/agnostik 5.10.x pattern — versioned install layout (`~/.cyrius/versions/<v>/{bin,lib}` + symlinks, required by cc5 ≥ 5.10.9 for arch-peer include resolution), version extracted from `cyrius.cyml` via grep, lockfile-hash verification step, ELF magic check, version-consistency gate against CHANGELOG

### Removed

- `.cyrius-toolchain` — obsolete; the cyrius version is now declared in `cyrius.cyml`
- `sakshi_full` stdlib entry — not present in 5.10.x stdlib (`sakshi` alone is sufficient)

### Fixed

- `.gitignore` ambiguity: `lib/*.cyr` (which could match `src/lib/*.cyr` at any depth) replaced with anchored `/lib/`. Added `cyrius.lock` is tracked; `/lib/` and `/dist/` are not.

## [1.0.0] — 2026-04-13

Complete rewrite from Rust to Cyrius. Rust source preserved in `rust-old/` for reference.

### Added

**18 modules ported with full API parity:**

- **error** — `NeinError` enum (7 variants), packed Result helpers (`nein_ok`, `nein_err`, `err_code`)
- **validate** — 8 injection-safe validators (identifier, addr, iface, ct_state, comment, log_prefix, nft_element, family)
- **rule** — 30 Match variants, 13 Verdict variants, Rule struct with render + validate. `RejectReason`, `Protocol`, `RateUnit`, `QuotaMode`, `QuotaUnit`, `PktType`, `Ipv6ExtHdr`, `CmpOp`, `LogLevel` sub-enums
- **set** — Named sets (ipv4_addr, ipv6_addr, inet_service, inet_proto, ifname) with interval/timeout/constant flags; verdict maps with Accept/Drop/Jump
- **nat** — DNAT, SNAT, Masquerade, Redirect, DnatRange with IPv6 bracket wrapping; `port_forward`, `port_range_forward`, `container_masquerade` helpers
- **chain** — ChainType, Hook, Policy; base and regular chains; ChainRule wrapper dispatches rule vs NAT rendering
- **table** — Family, Define, Flowtable, CtTimeout; render order: defines → flowtables → ct_timeouts → sets → maps → chains
- **firewall** — Top-level manager with add_table, render, full-tree validate
- **builder** — `basic_host_firewall`, `container_bridge`, `service_policy` pre-built configurations
- **policy** — NetworkPolicy with ingress/egress rules, "any" peer handling, `agent_to_agent` convenience
- **geoip** — Country-based blocking with interval sets, dual-stack IPv4/IPv6, ISO 3166-1 alpha-2 validation
- **mesh** — Envoy sidecar rules with UID/CIDR/port exclusions, configurable inbound/outbound ports, transparent TCP redirect
- **bridge** — BridgeFirewall with port mappings, O(1) set-based isolation groups, duplicate port detection
- **engine** — Multi-agent PolicyEngine with dispatch chains, per-agent in/out chains, O(1) host restriction sets; `Transport` enum (TCP/UDP/QUIC); `PortSpec` helpers
- **config** — String→enum dispatchers for TOML/JSON/CLI configuration sources (16 enum types)
- **netns** — `NamespaceFirewall` builder for per-agent network namespace rulesets (established/loopback/DNS defaults + inbound/outbound port allow-lists and host restrictions); pairs with agnosys's `netns_apply_nftables_ruleset` for in-namespace apply
- **apply** — execute rulesets via `nft -f -` using fork+pipe+execve (synchronous); batch ops (`apply_ruleset_str`, `apply_firewall`, `flush_ruleset`); table/chain ops (`flush_table`, `delete_table`, `flush_chain`, `delete_chain`); incremental rule ops (`add_rule_live`, `insert_rule_live`, `add_rule_after_live`, `replace_rule_live`, `delete_rule_live`); `list_ruleset`, `list_ruleset_with_handles`
- **inspect** — `status()` returns `FirewallStatus { tables, total_rules, raw_ruleset }` parsed from live `nft list ruleset` output

### Testing

- 580 test assertions across 42 test groups (was 409 in Rust era)
- 31 benchmarks covering validators, rule rendering, full firewall generation, multi-agent engine, and namespace firewall
- Apply path smoke-tested end-to-end: non-root `list_ruleset` returns `Err` cleanly (no crash, no hang)
- Fuzz harness covering validators, rule rendering, NAT, and config dispatchers

### Performance (Cyrius)

| Benchmark | Time |
|-----------|------|
| `validate_*` (injection checks) | 450ns–1us |
| `rule_render/simple` | 1us |
| `rule_render/complex` (6 matches + comment) | 3us |
| `nat_dnat_render` | 1us |
| `basic_host_firewall` (full render) | 13us |
| `container_bridge` | 21us |
| `mesh_render` | 24us |
| `bridge_render` (port mappings + iso) | 48us |
| `geoip_render` | 11us |
| `engine_10_agents_render` | 400us |
| `netns_render` | 34us |

### Changed

- **Language**: Rust → Cyrius (sovereign systems language, compiled by cc3)
- **Code size**: ~7,913 LOC Rust → ~3,553 LOC Cyrius (55% reduction across ported modules)
- **Dependencies**: serde/thiserror/tracing/tokio → cyrius stdlib + agnosys/agnostik deps
- **Error handling**: `Result<T, NeinError>` → stdlib tagged Result (`Ok`/`Err`/`is_err_result`/`payload`)
- **Feature gates**: Cargo `#[cfg(feature = ...)]` → cyrius preprocessor `#ifdef`
- **TOML support**: Scoped to string→enum dispatchers (full struct parsing awaits sutra port)

### Deferred (blocked on upstream)

- `mcp` — blocked on [bote](https://github.com/MacCracken/bote) Cyrius port
- Full TOML struct parsing — blocked on sutra port start (only consumer)

### Security

All validators preserved from Rust: dangerous-character rejection (`; { } | \n \r \0 \` $`), quote filtering for comments/log prefixes/set elements, length limits (identifiers 64, interfaces 15, comments 128, log prefixes 64). `Match::Raw` remains the explicit, documented escape hatch.

## [0.90.0] — 2026-04-02

### Added

#### Phase 4 — Production Hardening
- **Define variables**: `Define` struct for `define $VAR = value;` inside tables
- **Flowtables**: `Flowtable` struct for hardware offload (`flowtable ft { hook ingress priority 0; devices = { eth0 }; }`)
- **Conntrack timeout policies**: `CtTimeout` struct with per-protocol timeout tuning (`ct timeout name { protocol tcp; policy = { established: 7200 }; }`)
- **Quota rules**: `QuotaMode`/`QuotaUnit` enums + `Match::Quota` for byte-based rate limiting (`quota over 25 mbytes`)
- **Mark setting verdicts**: `Verdict::SetMark(u32)`, `Verdict::SetCtMark(u32)` for packet/conntrack marking
- **NAT port range mappings**: `NatRule::DnatRange` + `port_range_forward()` for range-to-range DNAT (`80-89 -> 8080-8089`)
- **Rule insertion ordering**: `insert_rule()` (beginning of chain), `add_rule_after()` (after handle)
- **Rule replacement**: `replace_rule()` for atomic handle-based rule updates
- **Chain operations**: `flush_chain()`, `delete_chain()` in apply module
- `Table` struct extended with `defines`, `flowtables`, `ct_timeouts` fields
- Render order: defines, flowtables, ct_timeouts, sets, maps, chains

#### Phase 5 — Deep Protocol Support
- **ICMP type+code**: `Match::IcmpTypeCode(String, u8)`, `Match::Icmpv6TypeCode(String, u8)`
- **VLAN ID matching**: `Match::VlanId(u16)` — validated 0-4094
- **DSCP/ToS matching**: `Match::Dscp(u8)` — validated 0-63
- **IPv6 extension headers**: `Ipv6ExtHdr` enum + `Match::Ipv6ExtHdrExists` (hbh, rt, frag, dst, mh, auth)
- **Fragment matching**: `Match::FragOff { mask, op, value }` with typed `CmpOp` enum
- **Packet type matching**: `PktType` enum + `Match::PktType` (unicast, broadcast, multicast)
- **Enhanced logging**: `LogLevel` enum + `Verdict::LogAdvanced { prefix, level, group, snaplen }`
- **Named counters**: `Verdict::CounterNamed(String)` for `counter name "name"` references

#### Phase 6 — Ergonomics
- **Bulk match builders**: `Rule::matching_ports()`, `matching_addrs()`, `matching_addrs6()` — anonymous set syntax with input validation
- **Set-based isolation**: bridge isolation groups now use O(1) nftables set lookups instead of O(n^2) explicit rules
- **Set-based outbound hosts**: PolicyEngine outbound host restrictions use named sets instead of O(n*M) rules
- **Rule deduplication**: `Firewall::deduplicate()` removes adjacent duplicate rules

#### Phase 7 — Ecosystem Integration
- **daimon**: `firewall` feature wires `nein_status`/`nein_allow`/`nein_deny`/`nein_list` MCP tools into daimon's handler registry
- **aegis**: `firewall` feature adds `isolate_agent()`, `rate_limit_agent()`, `hardened_host()` firewall profiles
- **sutra**: `nein` module implementing `SutraModule` trait with `apply`/`check`/`flush` actions for fleet firewall configs
- **stiva**: container port mapping NAT rules now applied to nftables via `nft -f -` on container connect

#### Phase 8 — QUIC Support
- **Transport enum**: `Transport::Tcp`/`Udp`/`Quic` in PolicyEngine — QUIC maps to UDP protocol with semantic distinction in policy comments
- **QUIC rate limiting**: `rate_limit_quic()` convenience function with 2x burst for connection migration protection
- `rate_limit_udp()` convenience function
- `PortSpec::quic(port)` constructor

#### Production Firewall Completeness
- **Reject with reason**: `Verdict::RejectWith(RejectReason)` — TCP RST, ICMP host/port/net/admin-unreachable, ICMPx admin-prohibited
- **Connection count limiting**: `Match::ConnLimit(u32)` for per-source connection count (`ct count over N`)

#### v1.0 Readiness
- **Serde roundtrip tests**: 19 tests across all modules (rule, table, nat, engine types)
- **Config module**: TOML parsing for all Phase 4-8 types (defines, flowtables, ct_timeouts, quota, dscp, vlan, frag, pkttype, log_advanced, counter_named, set_mark, reject_with, conn_limit)
- **Doc-tests**: 6 doc-tests on key entry points (lib.rs, rule.rs, builder.rs, engine.rs, bridge.rs, netns.rs)
- **Scale benchmarks**: 1000-rule firewall (176µs render, 82µs validate), 100-agent engine (548µs to_firewall, 320µs render)
- **ADRs**: 3 new records — set-based isolation (007), typed enums over strings (008), non-exhaustive structs (009)
- **Tracing**: added structured logging to bridge, mesh, geoip, engine, policy, config, inspect modules

### Changed
- `bote` dependency changed from path to crates.io `v0.91`
- `agnosys` dependency changed from path to git tag `v0.50.0`
- `criterion` upgraded from `0.5` to `0.8` (`black_box` migrated to `std::hint::black_box`)
- `validate_addr()` now parses actual IP/CIDR via `std::net::IpAddr` instead of character-set-only checks
- `validate_family()` added — closed set validation for nftables address families
- All `apply.rs` incremental functions validate `family` param against closed set
- `Rule::render()` rewritten with `write!` to single buffer (was `Vec<String>` + `join`) — **60% faster rendering**
- `Chain::render()`, `Table::render()` use `write!` with pre-allocation
- `mcp::build_allow_rule`/`build_deny_rule` now validate `table` and `chain` fields
- `port_range_forward()` uses `saturating_sub`/`saturating_add` to prevent overflow
- `#[non_exhaustive]` added to all public enums and structs
- `#[must_use]` added to ~70 pure/builder functions
- `#[inline]` added to hot-path functions (`Rule::new`, `render`, `matching`)
- `Hash` derived on all public enums and value structs
- `Serialize`/`Deserialize` added to `Firewall`, `PolicyEngine`, `GeoIpBlocklist`, `BridgeFirewall`, `FirewallStatus`, `RuleHandle`
- `PartialEq`/`Eq` added to all config and MCP types
- Makefile, bench-track.sh, CI workflows switched from `--all-features` to `--features full`
- `deny.toml` updated with `allow-git` for agnosys GitHub URL
- SECURITY.md updated with v0.90.0 support, new attack surfaces, standards compliance section
- Threat model updated with incremental apply injection, MCP tool input, supply chain sections

### Fixed
- `mcp.rs` formatting (was only `cargo fmt` failure at session start)
- `config.rs` redundant `let mut chain = chain;` re-binding
- `apply.rs` incremental functions now validate all parameters before interpolation (security)
- `matching_addrs()`/`matching_addrs6()` now validate each address before embedding in `Raw` (security)
- `rate_limit_quic()` burst uses `saturating_mul` to prevent overflow
- `CtTimeout` validates protocol is TCP/UDP only, l3proto is Ip/Ip6 only
- `Flowtable` validates at least one device is present
- CI `cargo test --doc` now uses `--features full` so feature-gated doc-tests run
- Release workflow `sed` patterns fixed for `#[cfg(feature = "netns")]` stripping
- Release workflow uses `--allow-dirty` for publish after stripping private deps

### Performance
- `rule_render`: 305 ns → 123 ns (**-60%**)
- `rule_complex_render`: 497 ns → 268 ns (**-46%**)
- `bridge_large_render`: 45.4 µs → 27.0 µs (**-41%**)
- `engine_10_agents_render`: 40.8 µs → 14.9 µs (**-63%**)
- `mesh_render`: 2.96 µs → 1.22 µs (**-59%**)
- Bridge isolation: O(n^2) → O(1) per group via nftables sets
- PolicyEngine outbound hosts: O(ports * hosts) → O(ports) via named sets
- Scale: 1000-rule render 176µs, 100-agent engine 548µs

### Tests
- 396 unit tests, 7 integration tests, 6 doc-tests = **409 total** (up from 217 unit tests)

## [0.24.3] — 2026-03-24

### Added
- **`netns` feature**: agent network namespace firewall integration via agnosys
  - `NamespaceFirewall` builder — type-safe nftables rulesets for agent namespaces (established/related, loopback, DNS, inbound/outbound ports, host restrictions)
  - `apply_to_namespace()` — renders and applies firewall inside a namespace via `agnosys::netns::apply_nftables_ruleset`
  - 15 unit tests, doctest
  - Feature-gated behind `dep:agnosys` (optional path dependency, not included in `full` or `default` — agnosys is `publish = false`)

### Changed
- `full` feature no longer enables all features — excludes `netns` since agnosys is a private crate
- CI (`ci.yml`): `--all-features` replaced with `--features full` across all jobs (clippy, test, MSRV, coverage, benchmarks, docs) to avoid requiring private path dependencies
- `deny.toml`: switched from `all-features = true` to `features = ["full"]` for the same reason

## [0.22.3] — 2026-03-22

### Added
- Benchmark tracking script (`scripts/bench-track.sh`) — records criterion results to `benchmarks/history.tsv` with version, commit, and timestamp for historical performance tracking
- Expanded benchmarks: 22 criterion benchmarks covering all modules (rule render/validate, complex rules with IPv6/rate-limit/TCP-flags, NAT, host firewall, bridge small/large, engine 10 agents, policy, mesh, geoip 10 countries, set 1000 elements, TOML parse)
- 6 architecture decision records (ADRs) in `docs/decisions/`: render-not-execute, validate-before-apply, feature-gated-modules, raw-match-escape-hatch, chain-rule-enum, sets-in-tables
- Future roadmap (`docs/development/roadmap.md`): Phases 4-7 (production hardening, deep protocol support, ergonomics, ecosystem integration)
- Development section in README with quick-reference commands
- Documentation links in README (architecture, threat model, ADRs, testing guide)

### Changed
- Version bump for stiva 0.22.3 ecosystem release
- README roadmap replaced with link to `docs/development/roadmap.md` — completed phases removed (in CHANGELOG)
- `Makefile` adds `bench-track` target
- `CONTRIBUTING.md` expanded with benchmark tracking workflow
- `docs/guides/testing.md` expanded with historical benchmark tracking

## [0.21.3] — 2026-03-22

### Added

#### Publishing Infrastructure
- CI/CD pipeline (`.github/workflows/ci.yml`): 10-job pipeline — lint (3x feature combos), security audit, cargo-deny, test, test-minimal, MSRV, coverage (codecov), benchmarks (artifact upload), documentation (-D warnings), semver checks (PRs)
- Release automation (`.github/workflows/release.yml`): triadic version verification (VERSION + Cargo.toml + git tag), publish to crates.io, create GitHub release
- Community files: `CONTRIBUTING.md`, `SECURITY.md` (threat model, disclosure policy), `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1), `codecov.yml` (80% project, 75% patch)
- 4 runnable examples: `host_firewall`, `container_bridge`, `policy_engine`, `geoip_blocklist` (feature-gated)
- 3 fuzz targets: `fuzz_rule_render`, `fuzz_toml_config`, `fuzz_validation` (libfuzzer)
- Supply chain: `supply-chain/config.toml`, `supply-chain/audits.toml` (cargo-vet)
- Documentation: `docs/architecture/overview.md`, `docs/development/threat-model.md`, `docs/guides/testing.md`
- Expanded `Makefile`: coverage, fuzz, clippy --all-features, doc with -D warnings
- `Cargo.toml`: publish excludes, example entries with required-features
- Expanded `lib.rs` module documentation with feature table

#### Firewall Features
- **TCP flags matching**: `Match::TcpFlags` renders as `tcp flags { syn, fin }`
- **ICMP type matching**: `Match::IcmpType`, `Match::Icmpv6Type` for fine-grained ICMP filtering
- **Packet mark matching**: `Match::MetaMark` for `meta mark` matching
- **IPv6 DNAT fix**: brackets around IPv6 addresses in DNAT rendering (`dnat to [addr]:port`)
- Improved config parse error messages — all parsers now list valid options on error

#### Phase 3 — Advanced
- **Named sets and maps** (core): `NftSet` with element types (ipv4_addr, ipv6_addr, inet_service, inet_proto, ifname), flags (constant, interval, timeout). `NftMap` verdict maps. Integrated into `Table` — sets/maps render before chains
- **IPv6 support**: `Match::SourceAddr6`/`DestAddr6` for `ip6 saddr`/`ip6 daddr`. `deny_source6()` convenience function. `validate_addr` accepts IPv6 notation
- **Rate limiting**: `Match::Limit { rate, unit, burst }` renders as `limit rate N/unit burst M packets`. `RateUnit` enum (second/minute/hour/day). `rate_limit_tcp()` convenience
- **Connection tracking helpers**: `Match::CtHelper` renders as `ct helper "name"` with identifier validation
- **Set membership matching**: `Match::SetLookup { field, set_name }` renders as `field @setname`. `match_set()` convenience
- **TOML config** (`config` feature): `from_toml()`/`to_toml()` for firewall config files. Tagged union match types, all verdict/family/hook/chain_type variants. Round-trip serialization for sutra playbooks
- **GeoIP blocking** (`geoip` feature): `GeoIpBlocklist` with `CountryBlock` entries. Generates nftables interval sets per country + drop rules. Dual-stack (IPv4 + IPv6 in separate tables). Country code validation (ISO 3166-1 alpha-2)
- `validate_nft_element()` for set/map element validation
- `Eq` added to `ChainRule`, `Chain`, `Table`, `NetworkPolicy`
- `Clone` added to `Firewall`
- MCP `build_allow_rule`/`build_deny_rule` now validate source CIDRs
- 255 unit tests, 7 integration tests

#### Phase 2 — Daimon Integration
- **Agent policy engine** (`engine` feature): `PolicyEngine` manages per-agent network policies with `AgentPolicy`, `PortSpec`. Generates unified firewall with dispatch chains that jump to per-agent `{id}_in`/`{id}_out` chains. Supports inbound/outbound port control, outbound host restrictions, established/loopback toggles
- **Dynamic rule operations** in `apply` module: `add_rule()`, `delete_rule()` for incremental rule management; `list_ruleset_with_handles()`, `find_rules_by_comment()`, `parse_rules_with_handles()` for rule discovery by comment prefix; `flush_table()`, `delete_table()` for table-level operations
- **Service mesh sidecar proxy** (`mesh` feature): `SidecarConfig` with Envoy defaults (ports 15006/15001, UID 1337). Generates transparent TCP redirect rules with UID-based proxy bypass, CIDR exclusions, port exclusions for both inbound and outbound interception
- **MCP tool building blocks** (`mcp` feature): `ToolDescriptor`, `ToolResult`, request/response types for `nein_status`, `nein_allow`, `nein_deny`, `nein_list`. Includes `build_allow_rule()` and `build_deny_rule()` helpers, `tool_descriptors()` for MCP registration

#### Phase 1 — Stiva Integration
- **Bridge module** (`bridge` feature): `BridgeConfig`, `BridgeFirewall`, `PortMapping`, `IsolationGroup` — full container bridge firewall management
- Port mapping lifecycle: `add_port_mapping` (with duplicate detection), `remove_port_mapping`
- Network isolation groups with cross-CIDR intra-group traffic rules
- Integration tests (`tests/integration.rs`) — 7 tests gated behind `NEIN_INTEGRATION=1` env var, require root + nft
- Criterion benchmarks (`benches/benchmarks.rs`) — rule render, validate, NAT render, host firewall, bridge firewall (small/large), policy, 100-rule validation

#### Phase 0 — Foundation
- Input validation module (`validate`) — rejects dangerous characters in addresses, interface names, identifiers, comments, and log prefixes to prevent nftables injection
- `Firewall::validate()` — walks all tables/chains/rules, called automatically before `apply()`
- `Rule::validate()` and `NatRule::validate()` for per-rule validation
- `NetworkPolicy::validate()` — checks policy name and peer addresses
- `ChainRule` enum — chains now natively hold both filter rules (`Rule`) and NAT rules (`NatRule`)
- `Chain::add_nat_rule()` for direct NAT rule insertion without `Match::Raw` workaround
- `Verdict` implements `Display`
- `Firewall::tables()` accessor
- `DPortRange(lo, hi)` validation rejects inverted ranges
- `PartialEq`/`Eq` derives on `Rule`, `Match`, `Table`, `Chain`, `NatRule`, `ChainRule`, `NetworkPolicy`, `PolicyRule`, `PolicyPort`
- **Bridge module** (`bridge` feature): `BridgeConfig`, `BridgeFirewall`, `PortMapping`, `IsolationGroup` — full container bridge firewall management
- Port mapping lifecycle: `add_port_mapping` (with duplicate detection), `remove_port_mapping`
- Network isolation groups with cross-CIDR intra-group traffic rules
- Integration tests (`tests/integration.rs`) — 7 tests gated behind `NEIN_INTEGRATION=1` env var, require root + nft
- Criterion benchmarks (`benches/benchmarks.rs`) — rule render, validate, NAT render, host firewall, bridge firewall (small/large), policy, 100-rule validation
- 70 unit tests, 6 integration tests (up from 24)

### Fixed
- Zombie process in `apply_ruleset` — child is now always waited on, even if stdin write fails
- `inspect::status()` no longer swallows errors — propagates `list_ruleset` failures via `?`
- `container_bridge` builder no longer wraps NAT rules through `Match::Raw`, eliminating a validation bypass

### Changed
- Feature flags now gate modules: `nat`, `policy`, `inspect`, `apply`, `builder`, `bridge` (previously decorative)
- `tokio` is optional, gated behind the `apply` feature
- Default features: `nat`, `policy`, `apply`, `builder`, `bridge`
- Removed unused `rules` feature (core types always compiled)

### Removed
- Unused dependencies: `anyhow`, `serde_json`, `toml`, `chrono`, `uuid`, `nix`
- Unused `validate_nft_value` function
- Unused `_agent_dest` parameter from `builder::service_policy()`

### Security
- `Match::Raw` documented as unvalidated escape hatch — must not receive user-controlled input
- `Firewall::flush()` documented as flushing the entire host ruleset, not just owned tables
