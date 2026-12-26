# Roadmap

Last refresh: 2026-12-24 (post v1.9.4 — cyrius 6.7.24, runnable documentation examples. Forward-looking only: completed items removed.)

This file tracks **what is next**. Shipped history lives in
[`CHANGELOG.md`](../../CHANGELOG.md); audit findings and their status in
[`../audit/`](../audit/) (latest: [2026-11-03](../audit/2026-11-03-audit.md));
lessons that cost a round of investigation in [`traps.md`](traps.md).

---

## Where things stand — v1.9.4

nein is feature-complete for the consumers identified at port time (stiva,
daimon, aegis, sutra): 21 modules, 411 public fns, 1,432 unit + 73 integration
assertions, 64 benchmarks, 7 fuzz drivers, and four tests that have real nft
judge nein: a load test (every builder's output loads), a grammar test (every
name rule and a few hundred IPv6 spellings), a convergence test (what nein
applied diffs as in sync, and a perturbed ruleset converges), and a family test
(what validates in each family and under each base chain loads: 3,557 cases).
Nine documentation examples run in CI. Pinned at cyrius 6.7.24, with bote 3.9.0,
libro 2.15.0, majra 2.13.1, sigil 3.14.10 and patra 1.17.3. Every
MEDIUM-or-higher finding of the 2026-11-03 audit is fixed, and of its deferred
LOWs I-10 and B-8 (1.9.1), P-8 (1.9.2) and the family class found probing for
it (1.9.3); the open ones are below. Consumers
still on cyrius 6.6.x stay on nein 1.7.1, the last release built on 6.6.20.

Everything below is driven by a consumer, by the language, or by a finding
deferred with a reason — not by speculation.

---

## 1.9.x → 2.0.0

### 1.9.x — hardening and follow-ups

- **What the family check does not model** (1.9.3). `firewall_validate`
  holds each rule to its table's family and to the hooks of every base chain
  that reaches it, as nft 1.1.7 does (probed on Linux 7.2, and the family test
  agrees on 7.3). It does not model:
  - jumps through a verdict map (only `match_raw` can reference one);
  - a jump to a chain the target does not declare, which may exist live;
  - `match_raw` text;
  - an older kernel, which may refuse more (inet's `ingress` hook is newer than
    the others).

  Each still fails closed at apply. Re-run `tests/integration/nft_family.tcyr`
  on each nft and kernel the consumers move to. Its NOTE lines name
  anything nein refuses that the installed nft takes.
- **Spellings the diff does not model** (1.9.2). The comparison predicts nft
  1.1.7's listing. Three things still churn, each costing a rebuilt chain, never
  a false match: `match_raw` text (compared as written), nft's dependency
  elision (an ip table drops `meta l4proto tcp` before `reject with tcp reset`),
  and nft built on musl, whose inet_ntop prints `::c000:201` where glibc prints
  `::192.0.2.1`. Re-run `tests/integration/diff_converge.tcyr` on each nft
  release the consumers move to; it names every form that churns.
- **Parse `nft -j` instead of the text listing.** Now the fix for one audit
  finding, not two. Text quoting is not reversible (P-4 — 1.8.2 refuses an
  unbalanced listing rather than guess), and JSON gives exact strings. P-8, the
  churn the item was also for, is fixed in 1.9.2 by comparing in nft's
  spelling. JSON would not have fixed it alone: nft's JSON carries the same
  canonical values (`10.0.0.5`, not `10.0.0.5/32`). The fuzz harness
  (`fuzz/diff_parse_live.fcyr`) carries over.
- **Engine dispatch by process, not by source address** (audit B-2, related).
  Outbound dispatch keys on `ip saddr`, which any local process can choose with
  `bind()`. `meta skuid` / `socket cgroupv2` binds a policy to the process.
- **Named stateful objects** (audit I-7, part). `counter name "x"` references
  a counter object nein's table model cannot declare, so it fails at apply
  unless something outside nein declared that object in the same table (nft
  merges the table blocks, and then the reference resolves — checked on 1.1.7,
  1.9.1). Model counter / quota / limit objects in tables; retiring the verdict
  would break a consumer that declares its objects out of band.
- **Tighten the bench thresholds.** Since 1.8.2 the bench gate normalizes every
  delta by the run's median shift, so the cross-machine offset no longer has
  to fit inside the thresholds. The 90% (ns) / 80% (µs) thresholds and
  `BENCH_NS_THRESHOLD` were sized for that offset; after a few CI runs show the
  normalized spread (±27% on the first), drop them toward 50% and retire the
  per-bench override. CI passed on every tag from 1.8.2 to 1.9.3; reading
  their spread needs the job logs, which the GitHub API serves only to an
  authenticated caller. Since 1.9.4 the suite runs in passes, and the gate takes
  the best of three runs, and of up to nine before it fails. So the noise of one
  moment no longer has to fit inside the thresholds either: in 24 runs of the gate
  on the release machine, at load 18 to 49 on 16 threads, no benchmark was more
  than 27% over. What is left is to see the same on CI's runner.
- **Raise the coverage ratchets.** API test coverage is gated at 90% (1.9.4;
  71% at 1.9.1). The 40 fns left are bridge, policy, netns, geoip and mesh
  accessors, and two fns of apply that other public fns call. Doc
  coverage is gated at 20% (the deficit is one-line accessors). Raise each
  floor to the measured figure as it moves; never lower one.
- **The netns builder composes comments it never validates.** `nsf_build`
  writes `<agent> outbound <proto>:<port> -> <host>`, which a 64-byte agent
  name and a long IPv6 host push past 128 bytes; the firewall then fails
  `firewall_validate` (closed). The other builders check what they compose since
  1.9.1 (B-8); netns has no validator to put the check in, so it needs a new
  public `nsf_validate` — a minor's addition.
- **The keyword lists, the diff's spellings and the family rules are nft
  1.1.7's** (1.9.1–1.9.3). Re-probe on each nft release the
  consumers move to. `tests/integration/nft_grammar.tcyr` names any word the
  installed nft lists in its errors and refuses as a name. `diff_converge.tcyr`
  names any rule shape it lists in a spelling nein does not predict, and
  `nft_family.tcyr` any case nein and nft disagree on.
- **Gate the fns the tests enter.** `cyrius coverage --exec` runs the test files
  and counts the public fns a run enters: 409 of 410 at 1.9.4, where the gate's
  count of fns named in a test is 371 of 411. It runs the integration tests
  too, and CI's runner skips the four that need nft, so measure it there first,
  then set a floor.
- **Consumer adoption** (work in the consumers' repos, tracked here). As read
  from their trees for 1.9.4: daimon pins nein 1.9.3, stiva and aegis pin
  1.9.1, all three on cyrius 6.7.18. Built against 1.9.3, stricter validation
  included, each passed its nein-touching suites (daimon `mcp` 82, stiva
  667 + 902, aegis 533). 1.9.4 changes no public fn and no answer, so the move
  is a tag bump.
  - **daimon** migrated its gate per the host guide: it classifies with
    `nein_tool_class`, permits the offline tool, holds `READS_LIVE` and
    `MUTATES` behind switches that default off, and checks
    `nein_mcp_set_gate`'s result. Turning the switches on waits on caller
    identity for its `POST /v1/mcp/call` (daimon's roadmap).
  - **aegis → v2 signing**, once it signs rulesets at all (it consumes
    `dist/nein.cyr`, which carries no signing): keep the last applied seq per
    (key, scope), persist it only after `apply_signed_ruleset_v2` returns
    `Ok`, raise it on `NEIN_ERR_OUTCOME_UNKNOWN`, and never accept v1.
  - **stiva** no longer writes its ruleset to `/tmp/stiva-nft-ruleset.nft`: it
    stages it in a memfd and hands nft `/proc/self/fd/N`. Fixed in stiva.
  - GeoIP consumers: the default hook is prerouting since 1.9.0
    (`geoip_set_hook(bl, HOOK_INPUT)` for the old scope).
- **Full TOML struct parsing** — no longer blocked, and not built. The stdlib
  parses TOML 1.0 into a value tree since bayan 1.11.0
  (`bayan_toml_v_parse`; checked at cyrius 6.7.24 on nested tables, arrays of
  tables and a duplicate key, which it refuses), and `config.cyr` turns the
  strings in that tree into nein's enums. What is missing is the schema: which
  keys name a table, a chain, a rule. sutra is the consumer that asked, so the
  schema is its playbook's (below). A mapping belongs in a module of its own:
  in the core bundle it would make every consumer carry bayan.
- **More runnable examples.** `scripts/doctest.sh` runs the nine there are, in
  eight modules. The builders (policy, bridge, engine, mesh, netns, geoip)
  have none.

### 2.0.0 — breaking-API rewrite (language-gated, no date)

Reserved for a breaking change large enough to warrant a major — most likely a
rewrite on the primitives nein works around. The trigger was **fixed-width
integers and typed structs**, and cyrius has part of it: struct fields can be
`u8` / `u16` / `u32` and are packed to their width since 6.7.10. It does not
range-check them. Storing 70000 in a `u16` field compiles without a word at
6.7.24 and reads back 4464, so the validators below cannot go yet. In nein
every value is an i64 (ports, protocol numbers, priorities, handles, cstring
pointers share one width), and every compound value is hand-laid with
`alloc(N)` + `store64` / `load64` offsets.

- Express the domain at its real widths — `u16` ports, `u8` protocol / family /
  verdict, `i32` priority, `u64` handles — so a port of 70000 or a priority
  outside int32 cannot be constructed rather than being caught by a validator
  (the 1.8.2 audit added a dozen such range checks). This one waits for a
  checked narrowing store. Every public signature changes shape; consumers
  recompile.
- Replace the offset structs (`LiveRule`, rules, matches, NAT rules) with typed
  structs. That retires the `store64(lr + 16, …)` pattern — the root of the
  v1.5.5 block-stack OOB write — making the class unrepresentable. The
  language can do this one today.
- Retire the v1 signed envelope (`sign_ruleset`, `verify_ruleset`,
  `apply_signed_ruleset` and the `_hex` forms): it is unbound, and a verifier
  that still accepts it can be replayed through it. v2 has been the answer
  since 1.9.0; 2.0 is the first release allowed to remove a function.
- Fold in any 1.9.x contract that proved awkward to express without types.

No consumer needs it: until one does, or the language checks a narrow store,
everything fits under 1.x.

---

## Post-2.x

Driver-gated work that is best done once, on 2.0's typed model:

- **Fleet-playbook schema** (sutra). A serializable firewall plan independent
  of the in-memory builder API — defined once, on the final types. TOML can be
  parsed now (above). It waits on sutra, whose repository still holds the Rust
  program.
- **Diff-level table / chain create and delete** (sutra). `nein_diff`
  reconciles rules inside the chains the target declares (target-scoped since
  1.8.2); converging tables, chains, sets and maps themselves needs a consumer
  that reshapes schemas at runtime. Sutra's playbook layer is the likely first;
  it can move earlier if sutra's design lands first.
- **An agnos backend.** agnos has its own network stack and no nftables, so
  the apply layer refuses on `--agnos` (since 1.6.12). A backend is a different
  piece of work from a syscall shim, and has no consumer yet.

---

## Blocked on upstream

| Item | Blocked on |
|------|-----------|
| 2.0.0 rewrite, the width half | a narrowing store Cyrius checks |
| Full TOML struct parsing, fleet-playbook schema | sutra's port and its playbook design |

## Forward principles

- Don't ship docs-only releases — fold prose currency into the next release.
- Don't add deps speculatively. New deps need a function nein actually calls.
- A consumer-facing contract changes in a minor, designed with that consumer
  (as 1.9.0's were) — not in a patch, and not by surprise.
- Be careful what you call correct-by-construction. The v1.5.0 diff's
  byte-equality match was called that, and silently reordered rules (1.6.10,
  H-5); its live-rule parser was trusted, and deleted other tenants' rules and
  lost counter-led ones (1.8.2, P-1 / P-2). Prefer an argument from nftables'
  semantics over an argument from the absence of complaints — no consumer
  "measures pain" before a packet gets through.
- Load what you render. `tests/integration/nft_load.tcyr` has real nft load
  every builder's output; a substring test of rendered text proves nothing
  about whether nft accepts it — the mesh ruleset never loaded, and nothing
  noticed, until 1.8.2. The test needs nft and an unprivileged user namespace.
  Without them, as on CI's runner, it and the three others like it print SKIP
  and pass, so run them locally before every release.

---

For doc currency see [`doc-health.md`](../doc-health.md).
For per-module capability footprint see [`capability-map.md`](capability-map.md).
For threat surface see [`threat-model.md`](threat-model.md).
