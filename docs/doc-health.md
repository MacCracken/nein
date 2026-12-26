# Doc Health

Currency ledger for nein's prose documentation. Each row tracks the last
refresh against the codebase, the responsible reviewer cadence, and a
status traffic light.

Pattern lifted from agnosys/agnostik 1.2.x. Refresh policy:

- ✅ **Green** — refreshed in the current minor (≤ ~30 days)
- 🟠 **Yellow** — refreshed in the previous minor; due for a read-through
- 🔴 **Red** — multiple minors stale; rewrite candidate

Last refresh of this ledger: **2026-12-24** (post v1.9.4 — every doc that names
a pin, a coverage figure, a suite count or what a cyrius subcommand does
re-checked against cyrius 6.7.24; every README snippet built and run.
Previously post v1.9.3 — every doc that names
what validation checks, `nft_load`'s mode or a suite count re-checked against
the 1.9.3 code. Previously post v1.9.2 — every doc that names
the diff's matching, a bote pin, a coverage floor or a suite count re-checked
against the 1.9.2 code; testing.md's coverage section, stale at the 1.6.9
figures, corrected. Previously post v1.9.1 — every doc that names
a validator, a builder's composed names, a bote pin or a suite count re-checked
against the 1.9.1 code; SECURITY.md's own refresh line, stale since 1.6.5,
corrected. Previously post v1.9.0 — every doc that names
the MCP gate, the tool classes, signing, the apply outcome, GeoIP's hook, a bote
pin or a suite count re-checked against the 1.9.0 code. Previously post v1.8.2 —
the P(-1) audit's
documentation pass: every doc the repairs touched re-checked, and stale claims
corrected — a CLI command cyrius removed at 6.7.12, an install recipe the toolchain
refuses since 6.7.7, the pin, the apply mechanism, CLAUDE.md's config description.
Previously 2026-08-21, post v1.6.10 — a **full
staleness sweep**, the first since the v1.6.4 content pass. Every checkable
claim in every prose doc was re-verified against the code; 1.6.7–1.6.10 had
shipped four releases' worth of change against docs last content-refreshed at
v1.6.5, so most counts and several behavioural descriptions were stale.

Corrections of note: the threat model's T-7 asserted that a green build implies
zero symbol collisions — false on both halves, and it exposed a real gap in the
type-check gate (the toolchain's `compile …` line has no trailing newline, so
the first warning of every build was invisible to `^warning:`); T-8's "no
floating tags" was untrue of the installer fetch path; `capability-map.md` was
missing the 1.6.10 `rt_sigaction` syscall, which would have made a seccomp
profile built from it kill the first apply, and it wrongly claimed the
read-only MCP tools have no syscall surface; `overview.md` still described
feature-gated modules per the now-superseded ADR-0003; and `testing.md`
documented a fuzz iteration count and timeout that never existed, plus a
`NEIN_INTEGRATION` env gate that no code has ever read.

The prior header of this ledger described v1.6.10 as "the `.deps` sidecar
packaging fix" — that was **v1.6.6**; 1.6.10 closed the P(-1) audit's open
findings.)

## Top-level docs

| Doc | Last refresh | Status | Notes |
|-----|--------------|--------|-------|
| `README.md` | 2026-12-24 | ✅ | v1.9.4: three examples that no longer compiled (a `Result` bound to one name), `SYS_EXIT`, a dry diff reads the live ruleset; 1,432 + 73 assertions; the doctest script. v1.9.3: suite counts 1,432 + 41 / 64 benches, family test. v1.9.2: `diff` row (in sync means in nft's spelling; a differing chain rebuilt atomically, not "the minimal op set"); suite counts 1,327 + 41 / 63 benches, diff-convergence test. v1.9.1: `validate` row names the nft-grammar checks; suite counts 1,145 + 41 / 59 benches, nft load and grammar tests. v1.9.0: `sign` / `mcp` rows (v2, gate contract); GeoIP example notes the prerouting default; suite counts 993 + 41 / 56 benches / 7 fuzz drivers. v1.8.2: `cyrius tests` (removed in cyrius 6.7.12) → `cyrius test tests`; counts 870 unit / 6 fuzz drivers / nft load test; apply row → memfd; examples use `firewall_render_checked`. v1.6.10 sweep: test count 664→754, benchmarks 31→48, dev recipe now uses `cyrius tests`; the idempotent-apply section rewritten for the 1.6.10 ordered-rebuild diff semantics and the validation/dry-run behaviour. All 47 fns used in the code examples verified against the API snapshot. Prior v1.6.4 sweep: Prior v1.6.4 sweep: 19→21 modules (added `sign`/`mcp` rows), 601→664 tests, removed the stale "mcp blocked on bote" bullet, `agnosys`→`agnodrm`. |
| `CHANGELOG.md` | 2026-12-24 | ✅ | Updated each release (entries through v1.9.4). |
| `CLAUDE.md` | 2026-12-24 | ✅ | v1.9.4: status line, pin, coverage floors 90% / 20%; what `cyrius coverage` measures; `SYS_EXIT`. v1.9.3: status line (1.9.3, counts, the family and hook checks). v1.9.2: status line (1.9.2, counts, bote 3.8.15), coverage floors 89% / 19%, the 80% direction reached. v1.9.1: status line (1.9.1, counts, 411 fns, bote 3.8.9), coverage floors 71% / 19%. v1.9.0: status line (1.9.0, counts, 410 fns), coverage floors 68% / 19%. v1.8.2: facts only — pin `6.5.33` → `6.7.18`, status line → 1.8.2, `config.cyr` is enum dispatch (it was described as TOML serialization; there is no TOML parser), coverage floors → 65% (262/397) / 17% (71/397). v1.6.10: status line → 1.6.10, counts → 754/48/394; the "80%+ coverage target" replaced with the two measured, gated figures. v1.6.6: status line → 1.6.6 (+ sidecar-fix note). v1.6.5: status line → 1.6.5, pin `6.4.66`→`6.5.33`. Prior v1.6.4 sweep: status line → v1.6.4; architecture tree +`firewall`/`sign`/`mcp`; `cc5`/`cc3`→`cycc`; pin `5.10.34`→`6.4.66`; `cyrius.toml`→`cyrius.cyml`; explicit-deps model; `/lib/` gitignore. |
| `CONTRIBUTING.md` | 2026-12-24 | ✅ | v1.9.4: pin note "as of 1.9.4"; the install recipe downloads, then runs; the doctest script and prelude; the bench gate's limit under 1 µs is 90%, not 50%. v1.9.3: pin note "as of 1.9.3". v1.9.2: pin note "as of 1.9.2". v1.9.1: pin note "as of 1.9.1". v1.9.0: pin note "as of 1.9.0". v1.8.2: install recipe was a 6.5.33 tarball laid out by hand (refused since cyrius 6.7.7) — now CI's installer keyed on the pin; `cyrius tests` → `cyrius test tests`. v1.6.5: install recipe `6.4.66`→`6.5.33`; CI-repro block rewritten for 6.5.x (`cyrius fmt --check`, not the stdout diff — the old recipe silently rewrites the tree), capacity now a real gate, `cyrius tests`/`fuzz`/`distlib` steps added; new **Cutting a Release** section + `bench-track.sh` baseline guidance. Prior v1.6.4 sweep: toolchain `5.10.34`→`6.4.66` install recipe, `cyrius lib sync` step, integration harness shipped, fuzz path `fuzz/*.fcyr`. |
| `SECURITY.md` | 2026-12-24 | ✅ | v1.9.4: refresh line; pins (T-8). v1.9.3: refresh line; the injection bullet gains the family and hook checks. v1.9.2: refresh line; a live diff never calls two different rules equal (T-2); the two unloadable shapes; bote 3.8.15. v1.9.1: refresh line corrected (it still read 2026-08-21 / v1.6.5); injection bullet gains the nft-grammar checks; bote 3.8.9. v1.9.0: supported versions gain `1.9.x`; T-4 bullet names `NEIN_ERR_OUTCOME_UNKNOWN`; new T-9 (v2 replay binding) and T-10 (gate contract) properties; T-8 bote → 3.8.0. v1.8.2: scope + T-4 bullet rewritten for the memfd apply path; T-3 override copied; T-8 bote → 3.7.6; supported versions gain `1.8.x` (1.8.0). v1.8.1: T-8 cyrius pin → `6.7.18`, dep set → libro 2.11.3 / majra 2.13.0 / bote 3.7.5 / sigil 3.13.15 / patra 1.16.6. v1.8.0: T-8 cyrius pin → `6.7.9`, dep set → libro 2.11.0 / majra 2.12.0 / bote 3.4.10 / sigil 3.13.11 / patra 1.16.0; supported versions gain `1.8.x`. v1.7.1: T-8 cyrius pin `6.5.33`→`6.6.20` and dep set retagged (libro 2.10.8 / majra 2.9.3 / bote 3.3.17 / sigil 3.13.10 / patra 1.15.2); supported-versions table gains `1.7.x`. v1.6.5: T-8 dep set retagged (libro 2.8.8 / majra 2.6.7 / bote 3.3.2 / sigil 3.12.9 / patra 1.13.9), sakshi noted as no longer a git dep, cyrius pin `6.5.33`, link to `dependencies.md`. Prior v1.6.4 sweep: supported versions `1.1.x`→`1.6.x`, cyrius pin, dep set (`agnosys`→libro/majra/bote/sigil/patra/sakshi), T-3 single pinned path. |
| `VERSION` | 2026-12-24 | ✅ | Mechanical (1.9.4, via `scripts/version-bump.sh`). |

## Architecture

| Doc | Last refresh | Status | Notes |
|-----|--------------|--------|-------|
| `docs/architecture/overview.md` | 2026-12-24 | ✅ | v1.9.4: the toolchain; the three `#ifdef`s. v1.9.3: firewall.cyr line (family and hook checks). v1.9.2: diff line; `_addr_canon`'s `b[16]` and `_sb_add_ipv6`'s `w[64]` in the buffer list. v1.9.1: public-fn count 410 → 411; validate line; `pe_validate`'s `alloc(alen * 16)` replaces `a[16]` / `b[16]` in the buffer list. v1.9.0: public-fn count 394 → 410; `sign` / `mcp` lines. v1.8.2: apply flow → memfd + pidfd deadline; the `var buf[N]` list rewritten (pipe fd arrays gone; argv, canonical-address and status buffers added). v1.6.10 sweep: refresh marker v1.6.5→v1.6.10, 383→394 fns, 8→9 validators, toolchain 6.4.x→6.5.33, consumer pin 1.6.4→1.6.10 with a "pin at or above 1.6.9" note, and the feature-gated-modules bullet rewritten — ADR-0003 is superseded and there are zero `#ifdef` in the tree. Prior: v1.6.5 re-read: module map and fn count (383) still accurate; refresh marker only. Prior v1.6.4 sweep: module map +`diff`/`sign`/`mcp`, fn count 348→383, `mcp` no longer "blocked", consumer + `dist/nein.cyr`/`dist/nein-mcp.cyr` bundle section current, `/usr/sbin/nft` path. |

## Decisions (ADRs)

ADRs are point-in-time records — they don't decay the way prose docs do.
Each ADR is dated at write-time; superseding ADRs reference the originals.

| ADR | Status | Notes |
|-----|--------|-------|
| 0001 Render-not-execute | ✅ Active | Foundational; still holds. |
| 0002 Validate-before-apply | ✅ Active | Reinforced by v1.1.2 `: cstring` annotation pass on validate.cyr. |
| 0003 Feature-gated modules (**superseded** v1.6.10) | ✅ Superseded | v1.9.4: its status header said the tree has no `#ifdef`; `apply.cyr` has three, for agnos. mcp and sign stay opt-in, by bundle and not by `#ifdef`. |
| 0004 Raw match escape hatch | ✅ Active | |
| 0005 ChainRule enum | ✅ Active | |
| 0006 Sets in tables | ✅ Active | |
| 0007 Set-based isolation | ✅ Active | |
| 0008 Typed enums over strings | ✅ Active | Aligns with cyrius 6.4.x type-check direction. |
| 0009 Non-exhaustive public structs | ✅ Active | |

## Development

| Doc | Last refresh | Status | Notes |
|-----|--------------|--------|-------|
| `docs/development/roadmap.md` | 2026-12-24 | ✅ | v1.9.4: doctests removed (shipped); CI does not load renders into nft, as it said; TOML and struct widths no longer blocked, with what is still missing; consumers' pins; a new item for the fns the tests enter. v1.9.3: the family item removed (shipped); what the family check does not model; re-probe item covers `nft_family`. v1.9.2: P-8 removed (shipped); `nft -j` rests on P-4 alone; new items — family-dependent rule validity, spellings the diff does not model; coverage at 89%; bench thresholds still waiting on CI logs; consumer adoption corrected from the consumers' trees (all on 1.9.1 / 6.7.18; daimon gate migrated; stiva memfd). v1.9.1: I-10 and B-8 removed (shipped); "Where things stand" → v1.9.1; named objects corrected (a reference resolves when the table already holds the object); netns-comments and keyword-list items added. v1.9.0: 1.9.0 section removed (shipped); "Where things stand" → v1.9.0; consumer adoption names daimon's gate migration and aegis's v2 adoption; coverage figures; v1 signing retired in 2.0. v1.8.2: **rewritten forward-looking only** — completed items removed, traps moved to `traps.md`, open work organised into 1.9.0 (consumer-contract changes with daimon / aegis) / 1.9.x / 2.0.0 / post-2.x. v1.8.1: refresh header + current-state → 1.8.1 / cyrius 6.7.18; the bench-gate P1 closed into Recently closed (three gates fixed: bench µs parsing, supply-chain family dirs, CI dist `.deps`); new trap — a gate's count is part of its claim. v1.8.0: refresh header + current-state → 1.8.0 / cyrius 6.7.9 (consumers ≥ 6.7.2; 6.6.x consumers stay on 1.7.1); new P1 — the bench-regression gate silently skips every bench ≥ 1 µs (27 of 48). v1.7.1: refresh header + current-state → 1.7.1 / cyrius 6.6.20; new trap (regenerate `cyrius.lock` on a pin move, don't patch it); the adopted cyrius 6.6.17 note removed. v1.6.6: current-state + refresh header → 1.6.6 (sidecar packaging fix). Bumped to v1.6.5 (toolchain 6.5.33 + dep refresh, 6.5.x tooling-behaviour notes, `dependencies.md` pointer). Prior: v1.6.4 (toolchain + dep refresh, bare-err bank); current-state module count 20→21. Release history lives in CHANGELOG.md. |
| `docs/development/threat-model.md` | 2026-12-24 | ✅ | v1.9.4: T-8 — the pins (they were 1.6.5's) and the installer download. v1.9.3: T-1 "and loadable where it sits" — family, header and hook checks, the residual of one nft and kernel. v1.9.2: T-2 gains the diff's comparison — the safety argument, and the residuals (another nft, musl inet_ntop, `match_raw`, dependency elision). v1.9.1: T-1 validator table gains `validate_nft_name` and the strict `validate_addr`, "validated must mean parseable", and the probed-keyword-list residual; T-5 notes `pe_validate`'s parse-once fix with measured numbers. v1.9.0: T-9 gains the v2 envelope and its residual; T-10 rewritten for the gate contract and tool classes; T-4's S-8 residual names the error code. v1.8.2: T-4 rewritten for the memfd apply path (both 1.6.10 residuals — no timeout, pipe deadlock — closed; new residuals: SIGCHLD race S-8, kernel minimums); T-3 notes the override is copied; scope + header current. v1.6.5: T-8 pin list retagged (libro 2.8.8 / majra 2.6.7 / bote 3.3.2 / sigil 3.12.9 / patra 1.13.9), sakshi's move out of the git dep set noted, cyrius pin `6.5.33`. Prior v1.6.4 pass — 1.6.x security surfaces modeled: added T-9 (Ed25519 signed-ruleset trust/integrity — key-substitution, tamper, downgrade, replay/keygen residuals), T-10 (MCP destructive-tool access control — fail-closed gate primitive vs. ungated-default fail-open), T-11 (MCP tool-argument injection + output escaping). Scope list +2 surfaces; T-8 pin still current. |
| `docs/development/capability-map.md` | 2026-12-24 | ✅ | v1.9.4: no capability change, traced on both toolchains; the version lines, stale since 1.6.10. v1.9.3: no capability change. v1.9.2: no capability change (the canonical comparison is computation-only; `diff_converge` runs nft from the test). v1.9.1: no capability change (validators are computation-only; the grammar test runs nft from the test). v1.9.0: `mcp` — the live readers are class `READS_LIVE`; `sign` — v2 is computation-only (no clock read). No syscall added. v1.8.2: **apply's syscall set changed** — memfd_create / pidfd_open / poll / kill / prctl / sigprocmask / fcntl / close_range / getpid / getppid / lseek / open(`/dev/null`) in, pipe out; seccomp warning added; `/dev/null` is now a filesystem path. v1.6.10 sweep: added the `rt_sigaction` direct syscall from the SIGPIPE guard to both the apply row and the Lens-2 roll-up (**a seccomp profile built from the older map kills the first apply**); corrected the claim that read-only MCP tools have no syscall surface — `nein_status`/`nein_list` fork+execve nft; noted `diff_compute` is not side-effect-free. v1.6.6: version block → 1.6.6. v1.6.5: version block → 1.6.5 / cyrius 6.5.33. Prior v1.6.4 sweep: Lens-2 single pinned nft path, added `sign` + `mcp` per-module entries (both transitive-only). |
| `docs/development/dependencies.md` | 2026-12-24 | ✅ | v1.9.4: pins, one rule for all five, the transitives table re-derived (69 files, 12 undeclared). v1.9.3: per-release row (no pin change). v1.9.2: bote-core → 3.8.15 in the pin and per-release tables. v1.9.1: bote-core → 3.8.9 in the pin and per-release tables. v1.9.0: bote-core → 3.8.0 in the pin and per-release tables. v1.8.2: bote-core → 3.7.6 in the pin and per-release tables. v1.8.1: pin table + per-release table → 1.8.1 (every rule agrees: newest releases, libro's sigil/patra = the snapshot fold); undeclared transitives 6 → 8 (`math`, the `unicode` family), 71 files. v1.8.0: pin table → 1.8.0; the tag-selection rule split in two — sigil / patra pin the toolchain snapshot's fold (the old single rule picked sigil 3.13.15 while 3.13.11 compiled); per-release pin table added. v1.7.1: pin table → 1.7.1 tags plus how tags are chosen (newest tag pinned ≤ nein's cyrius); undeclared-transitives table rewritten (14 → 6 modules, TLS stack gone); sidecar section rewritten for cyrius 6.6.18's compile-derived sidecars. v1.6.6: `[deps.*]` table row `bote`→`bote-core`; new section on why the section is named for the module, not the repo (the `distlib` basename==section-name rule that put `bote-core` in both sidecars as a stdlib leaf), and a sidecar rule note — a sidecar may name stdlib leaves only. **New at v1.6.5.** Prose home for the `[deps]` rationale removed from `cyrius.cyml` (the `.cyml` parser mis-resolves deps when comments sit inside the `stdlib` array). Covers the explicit build sequence, per-module justification, pin ordering, the sigil/patra top-level pins, and what was dropped (agnosys, vendored bote-core). |
| `docs/development/supply-chain-policy.md` | 2026-12-24 | ✅ | v1.9.4: attestation. v1.9.3: attestation version (no pin change). v1.9.2: attestation → bote-core 3.8.15. v1.9.1: attestation → bote-core 3.8.9. v1.9.0: attestation → bote-core 3.8.0. v1.8.2: attestation → bote-core 3.7.6. v1.8.1: attestation table → 1.8.1 tags / cyrius 6.7.18. v1.8.0: attestation table → 1.8.0 tags / cyrius 6.7.9. v1.7.1: attestation table → 1.7.1 tags / cyrius 6.6.20. **New at v1.6.8.** Successor to `rust-old/deny.toml`: allowed sources, pinning rules, the 12-entry SPDX licence allow-list, undeclared-transitive policy, and why `cyrius deny` cannot carry any of it. Enforced by `scripts/supply-chain.sh` as a CI gate. |
| `docs/audit/2026-11-03-audit.md` | 2026-11-07 | ✅ | v1.9.3: the family class fixed (197 + 295 cases, measured first); `nft_load`'s check mode recorded and fixed. v1.9.2: P-8 fixed (measured first); two shapes nft never loaded, fixed; the family-dependent reject class, deferred. v1.9.1: I-10 and B-8 fixed; two findings made while fixing them (digit-led names; an IPv6 spelling nft cannot parse), both fixed. v1.9.0: status note — M-2, M-3, replay binding, S-8 and B-9 (part) fixed. **New at v1.8.2.** The P(-1) audit after three toolchain moves: method, every finding with severity, fix and how it was verified, deferred items with reason and target, re-check of the 2026-08-21 fixes. |
| `docs/development/traps.md` | 2026-12-24 | ✅ | v1.9.4: two traps — a pipe into a reader that leaves early; repeating a measurement does not remove what it meets every time; four re-measured (type-check exemption, sigil / patra pins, coverage, doc check); doctest's silent drop. v1.9.3: trap — `nft -c` is not a load. v1.9.2: two traps — nft lists its own spelling (probe the listing); a test can pass a rule it never exercises (mutate it). v1.9.1: two traps — injection-safe is not parseable (probe the parser); a validator quadratic in repeated work. v1.9.0: three traps — `fncall2` reads a `Result` as its tag; a fuzzer only finds what its alphabet can spell; layout moves a benchmark. **New at v1.8.2.** The roadmap's "traps worth not re-stepping in", moved out when the roadmap became forward-only, plus two more (sigil pins the snapshot's fold; a test can enshrine the bug it should catch). |
| `docs/audit/2026-08-21-audit.md` | 2026-08-21 | ✅ | **New at v1.6.9.** P(-1) scaffold-hardening security audit of v1.6.8: 7 review areas, adversarial verification of every MEDIUM+ finding, 1 CRITICAL + 6 HIGH + 10 MEDIUM + 17 LOW confirmed, 5 CRITICAL/HIGH fixed in 1.6.9; remaining 3 HIGH + 8 MEDIUM + all 6 doc errors fixed in 1.6.10, dispositions recorded in place. Records open findings with severity and fix sketches. |
| `docs/development/port-completeness.md` | 2026-12-24 | ✅ | v1.9.4: Cargo's features became two bundles, not `#ifdef`s. **New at v1.6.7, amended at v1.6.8** (verdict past-tense; scale-benchmark claim corrected in place; `Cargo.toml` row added). Rust→Cyrius port-completeness audit: method, 172-fn and 22-enum disposition tables, the five intentional drops, the gaps closed at 1.6.7, and the verdict that `rust-old/` can be deleted. |

## Guides

| Doc | Last refresh | Status | Notes |
|-----|--------------|--------|-------|
| `docs/guides/testing.md` | 2026-12-24 | ✅ | v1.9.4: documentation examples; `diff_apply`; coverage figures; the suite runs in passes and the bench gate measures again before it fails. v1.9.3: 1,432 assertions / 62 groups; `nft_family`; `nft_load` loads for real; 64 benchmarks. v1.9.2: 1,327 assertions / 61 groups; `diff_converge`; 63 benchmarks; coverage section brought from the 1.6.9 figures to 89% / 19%. v1.9.1: 1,145 assertions / 58 groups; `nft_grammar`; 59 benchmarks; the validate fuzz driver's two relations. v1.9.0: 993 assertions / 55 groups; integration 39 with `apply_outcome`; 56 benchmarks and the layout caution; 7 fuzz drivers with `sign_v2_parse`. v1.8.2: 870 assertions; integration counts corrected (8 + 10) and the new `nft_load` test; 6 fuzz drivers incl. the strict `diff_parse_live` mutation fuzzer. v1.8.1: regression-gate section → the real thresholds (ns 90%, `validate_iface` 120%; was stated as 50%), the missing-benchmark rule, the coverage-stating summary line, and the latest-timestamp baseline. v1.6.10 sweep: assertions 664→754, integration 16→18, benchmarks 31→48; Coverage section rewritten for the two 1.6.9 gates (and why `cyrius coverage --min` is deliberately not wired); the fabricated fuzz "500 iterations / 10-second timeout" claim removed; "What CI Runs" now lists all 19 gates, having omitted deny / doc-coverage / test-coverage / supply-chain / deps--verify / fuzz / integration / dist-staleness. Prior v1.6.4 sweep: assertion count 580→664, integration harness shipped (16 tests), Fuzzing section rewritten (5 `fuzz/*.fcyr` drivers via `cyrius fuzz`), toolchain `5.10.x`→`6.4.x`. |
| `docs/guides/mcp-host-integration.md` | 2026-12-24 | ✅ | v1.9.4: example tag; bote pin 3.9.0. v1.9.3: example tag. v1.9.2: example tag; bote pin 3.8.15. v1.9.1: example tag; arguments — bote 3.8.6+ refuses repeated keys itself, `table` / `chain` are nft names. v1.9.0: gate section rewritten for the 1.9.0 contract (permit constant, install-once, offline-only default), class table, example gate, "Migrating a 1.8 gate", v2 signing, pin example 1.9.0. v1.8.2: registration is one bote call and returns the refused count; both gate hazards (M-2: a `Result` gate reads `Err` as permit; one gate per process) and what "read-only" does not mean (M-3); the argument rules. v1.8.1: the gate section no longer calls bote's `claims` "a reserved 0" — under bote 3.7.5 it is 0 without auth and a heap copy of the verified token with HTTP / WebSocket auth, passed to the gate unchanged. v1.6.10 sweep: verified clean — the 6-tool table, dispatch/gate signatures, read-only/admin split and sidecar claims all check out against the code; consumer `tag` → 1.6.10. v1.6.6: consumer `tag` → 1.6.6 + a pin-1.6.6-or-later warning; **removed a now-false claim** that `dist/nein-mcp.deps` lists `bote-core` (it did, and that was the bug) and a stale cyrius-6.4.x note about `thread`/`thread_local` folding into `std`. v1.6.5: consumer `tag` bumped to 1.6.5. Shipped v1.6.2: daimon MCP host integration — `dist/nein-mcp.cyr` consumption, dispatch adapter, access-control gate. Tag/version refs current at 1.6.6. |

Sutra playbook integration guides remain queued as that consumer wires
nein in. The daimon MCP guide above shipped across v1.6.0–v1.6.2.

## Sources

`docs/sources/` is not present and is not required — nein is a systems
library, not a science/math crate, so no academic citations are owed.

## Refresh cadence

Per CLAUDE.md's work-loop, **every minor release** (`x.Y.0`) is expected
to refresh this ledger plus any 🟠/🔴 docs above. Patches (`x.y.Z`) may
update individual rows without a full sweep. Touches to a tracked doc
should bump its row's "Last refresh" date in the same PR.
