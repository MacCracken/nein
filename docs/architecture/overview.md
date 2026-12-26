# Architecture Overview

Last refresh: **2026-12-24** (v1.9.4 — the toolchain. Previously v1.9.3 — `firewall_validate`'s family and hook checks. Previously v1.9.2 — the diff's comparison, `_addr_canon`'s buffers. Previously v1.9.1 — public-fn count; `validate_nft_name`; `pe_validate`'s address buffer. Previously v1.9.0 — public-fn count; `sign` and `mcp` descriptions. Previously v1.8.2 — the apply path's memfds and deadline; buffer list).

## Design Philosophy

nein is a **type-safe nftables rule generator** for the AGNOS ecosystem.
It provides Cyrius values that map to nftables concepts (tables, chains,
rules, sets, NAT, policies) and renders them to nftables syntax for
application via `nft -f -` (fork + execve from `src/lib/apply.cyr`, the ruleset
staged in a memfd on nft's stdin).

Key principles:

- **Type safety over string templating.** Enum variants (per ADR-0008)
  for match types, verdicts, protocols, families, and hooks prevent
  invalid combinations at construction. The Cyrius type-check arc
  (default-on since v5.10.26; current toolchain 6.7.24) adds a second layer at the
  `(s: cstring): i64` interface boundary on validators and
  constructors — a wrong-type arg fails the build, not the rule.
- **Validate before apply.** All caller-supplied strings flow through
  `validate_*` in `src/lib/validate.cyr` before rendering. `apply_firewall`
  calls `firewall_validate` automatically; `add_rule_live` and friends
  validate each parameter before interpolation.
- **Bundle-selected modules** (ADR-0003, superseded). Consumers pull in
  only what they need — but not via feature flags: ADR-0003 described Cargo
  features that have not existed since the port. The only `#ifdef`s in `src/`
  are apply.cyr's three for agnos, which has no nft. All 21 modules are included unconditionally, and a
  consumer instead picks a **bundle**: `dist/nein.cyr` (the 19-module core,
  bote/sigil-free) or `dist/nein-mcp.cyr` (core + `sign` + `mcp`).
- **Render, don't execute** (per ADR-0001). Most of the library is pure
  rule generation. Only `src/lib/apply.cyr` shells out to `nft`.
  `firewall_render` is observable before any apply, so callers can size
  the ruleset and refuse if implausible.

## Module Map

The on-disk layout (paths relative to repo root):

```
src/
  main.cyr            — top-level include graph + main() entry
  lib/
    error.cyr         — NeinError enum + nein_ok/nein_err/nein_err_code
    validate.cyr      — 10 public validators (security boundary; names and IPv6 checked against nft's grammar, 1.9.1)
    rule.cyr          — Match (30 variants), Verdict (13 variants), Rule
    set.cyr           — NftSet, NftMap (named sets + verdict maps)
    nat.cyr           — DNAT, SNAT, masquerade, redirect, DnatRange
    chain.cyr         — Chain, ChainType, Hook, Policy, ChainRule (ADR-0005)
    table.cyr         — Table, Family, Define, Flowtable, CtTimeout
    firewall.cyr      — Top-level Firewall manager (add_table, validate, render; validation holds each rule to its table's family and its base chains' hooks, 1.9.3)
    builder.cyr       — Pre-built configs (basic_host_firewall, container_bridge, service_policy)
    policy.cyr        — Kubernetes-style NetworkPolicy
    geoip.cyr         — Country-CIDR interval sets (dual-stack)
    mesh.cyr          — Envoy sidecar redirect rules
    bridge.cyr        — Container bridge (port maps + isolation groups, ADR-0007)
    engine.cyr        — Multi-agent PolicyEngine (dispatch chains + per-agent in/out)
    config.cyr        — String→enum dispatchers for TOML/JSON/CLI inputs
    netns.cyr         — Per-agent network namespace firewall builder
    apply.cyr         — nft execution layer (fork+pipe+execve)
    inspect.cyr       — Live firewall status parser
    diff.cyr          — Live-rule diff + idempotent apply (compares in the spelling nft lists, 1.9.2)
    sign.cyr          — Ed25519 ruleset signing (v1.6.1; replay-bound v2, v1.9.0)
    mcp.cyr           — MCP tool surface over bote (v1.6.0; gate contract, v1.9.0)
```

Each `.cyr` file is `include`d from `src/main.cyr` in dependency order:
core (error, validate) → primitive types (rule, set, nat, chain, table)
→ aggregator (firewall) → feature modules → integrators (apply, inspect).

## Data Flow

```
caller's Cyrius code (e.g. stiva, daimon, aegis, sutra)
        │
        ▼
  construction:  firewall_new() → table_new() → chain_base() →
                 chain_add_rule(rule_new(verdict_accept()))
        │
        ▼
  validation:    firewall_validate(fw)  ──→  Err(NEIN_ERR_INVALID_RULE) if bad
        │
        ▼
  rendering:     firewall_render(fw)    ──→  Str of nftables syntax
        │
        ▼
  apply:         apply_firewall(fw)     ──→  validate → render → memfd (whole ruleset)
                                              → fork → execve /usr/sbin/nft -f - (stdin = memfd)
                                              │
                                              └─→ pidfd wait, 60 s deadline, exit observed,
                                                  nft's stderr logged on failure,
                                                  Ok(0) / Err(NEIN_ERR_NFT_FAILED|PERMISSION_DENIED)
```

The apply layer is the only path that touches privileges; everything
else is pure rendering and can run with no permissions.

## Type Boundary

The public-fn surface is tracked in
[`docs/api-surface.snapshot`](../api-surface.snapshot) (411 fns as of
v1.9.1). The CI gate fails on unexplained adds or removes.

Conventions:

- **`cstring`** — null-terminated C string. Used at the API boundary
  for caller-supplied identifiers (table/chain names, addresses,
  interface names, comments, raw nftables fragments).
- **`Str`** — Cyrius value type (data ptr + length pair). Used
  internally for built rulesets and string-builder outputs. Five public
  fns take a `Str`: `apply_ruleset_str`, `diff_compute`, `diff_parse_live`,
  `parse_rules_with_handles`, and `sign_ruleset_body`.
- **`i64`** — port numbers, handles, enum discriminants, struct
  pointers (Cyrius doesn't distinguish pointer types).

The cstring boundary is the security surface — see threat model T-1.

## Rendering Idioms

Three CLAUDE.md-mandated idioms structure nein's internal code. v1.3.0
audited and confirmed adoption across the library.

### `str_builder` over manual offset-tracked writes

Every module that renders nftables grammar uses `str_builder_*` from
the stdlib for accumulation, not manual `var buf[N]` + offset
arithmetic. Call counts as of v1.3.0:

| Module | `str_builder_*` calls | Module | `str_builder_*` calls |
|--------|----------------------|--------|----------------------|
| table | 54 | netns | 26 |
| apply | 41 | bridge | 28 |
| engine | 39 | chain | 18 |
| policy | 10 |  | |

Modules with zero `str_builder` usage — `validate`, `config`, `builder`
— don't render strings: validate scans bytes, config dispatches enums,
builder composes pre-built values. The match holds.

The legitimate `var buf[N]` patterns (1.8.2):
- `argv[32]` in `apply.cyr` — nft's argv, built on the parent's frame
  BEFORE the fork so the child allocates nothing (audit S-1); `empty[8]`
  is the child's signal set (8 bytes, rt_sigprocmask's sigsetsize)
- `buf[4096]` in `apply.cyr` `_nein_memfd_read` — the read target for
  nft's captured stdout / stderr, at most 4096 per read (the pipe-era
  `pipe_in/err/out[16]` and `errbuf[4096]` are gone)
- `head[16]`, `tail[16]`, `four[16]` in `validate.cyr` `_addr_bytes` —
  16-byte canonical address buffers, filled byte by byte within 16. Since
  1.9.1 `pe_validate` keeps its agents' canonical addresses in one
  `alloc(alen * 16)` instead of `a[16]` / `b[16]`: agent i at `i * 16`,
  the last ending at `alen * 16`
- `b[16]` in `validate.cyr` `_addr_canon` (1.9.2) — `_addr_bytes`' 16
  bytes, then host bits masked in place: byte `off + (bit >> 3)` with
  `bit < 32` at `off = 12` (IPv4) or `bit < 128` at `off = 0`, so at most
  byte 15; `w[64]` in `_sb_add_ipv6` — eight i64 groups, `i * 8` for
  `i < 8`, the last ending at 64
- `bad[8]` / `st[8]` / `dst[8]` in `diff.cyr` / `mcp.cyr` — one i64 status
  slot each
- `buf[20]` in `_sb_add_hex` (`rule.cyr`) — reverse-write scratch for
  hex digits, copied into a str_builder at the end (correct usage)
- `block_stack[128]` in `inspect.cyr` and `diff_bstack[128]` in
  `diff.cyr` — the parsers' brace-nesting stacks: 16 i64 slots, depth
  clamped `< 15` on push and `> 0` on pop, so the maximum offset is 120
  of 128 (audited 2026-08-21; the sizing is exact)

The CI security-scan gate flags any new `var buf[≥4096]` for review;
≥ 65536 fails the build.

### Vec-of-pointers over hashmap for known-bounded sets

When the consumer-facing API exposes indexed iteration over a small,
bounded collection (e.g. agents in a `PolicyEngine`, isolation groups
in a `BridgeFirewall`), nein uses a Vec of pointer-sized handles with
a linear `_find_index` lookup, not a hashmap. Hashing is justified
only when the collection grows unbounded or lookups dominate.

Concrete instances:

- `engine.cyr` — `_pe_find_index(pe, agent_id)` walks the agent vec
  linearly. PolicyEngine instances typically carry < 100 agents; the
  vec stays warm in L1 cache and the dispatch chains generated downstream
  are also vec-ordered, so iteration locality matches.
- `bridge.cyr` — `bf_add_port_mapping(bf, pm)` linear-scans for
  duplicate `(host_port, protocol)` pairs. Same reasoning: small,
  bounded, lookup-rare relative to iteration.

This is ADR-0008-adjacent (typed enums over strings — same theme of
"prefer concrete over indexed") and is consistent with the CLAUDE.md
rule. It is not promoted to its own ADR because the pattern is
self-documenting at the call sites.

## Consumer Integration

The library has four declared downstream consumers in the AGNOS
ecosystem, each pulling a subset of the module surface:

| Consumer | Module surface | Purpose |
|----------|---------------|---------|
| **stiva** | bridge, nat | Container bridge networking, port mappings |
| **daimon** | engine, mesh, policy, mcp, sign | Service-mesh network policy, agent access control, MCP host integration |
| **aegis** | builder, geoip, firewall | Host firewall + GeoIP blocking |
| **sutra** | config, builder | Fleet-wide firewall playbooks (blocked on full TOML, roadmap v2.0.0) |

The `dist/nein.cyr` single-file bundle is the canonical consumption form
(bote/sigil-free), with an opt-in `dist/nein-mcp.cyr` bundle for MCP +
signing (see
[`docs/guides/mcp-host-integration.md`](../guides/mcp-host-integration.md)).
Consumers pull via `[deps.nein]` tag = "1.6.10" — **pin at or above 1.6.9**,
which is where the P(-1) audit's CRITICAL/HIGH security fixes landed. The
paired daimon-side wiring PR is the last open 1.6.x integration item.

## Architectural Decisions

The decision history lives in [`docs/decisions/`](../decisions/) as ADRs.
The ones with on-going relevance:

| ADR | Decision | Module |
|-----|----------|--------|
| 0001 | Render rules as strings, execute via `nft` stdin | apply |
| 0002 | Validate all inputs before rendering | validate, firewall |
| 0003 | Feature-gate optional modules (superseded: two bundles) | (all) |
| 0004 | `Raw` match variant as injection-conscious escape hatch | rule |
| 0005 | Unify filter and NAT rules via ChainRule | chain |
| 0006 | Named sets and maps rendered inside table blocks | set, table |
| 0007 | Set-based isolation rules (O(1) lookup vs N² rules) | bridge |
| 0008 | Typed enums over strings for closed sets | (all) |
| 0009 | Non-exhaustive public structs for forward-compat | (all) |
