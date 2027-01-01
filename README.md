# `casbin` — Pure Blood PERM Authorization Engine

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/casbin/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/casbin/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-apache2.svg" alt="Apache-2.0"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/casbin@v0.2.0`
> **Docs & Benchmarks:** [blood-libs.github.io/casbin/](https://blood-libs.github.io/casbin/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Parsers, Queries & Languages

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.038 ms | 1.209 ms | **Blood 31.45× faster** |
| WASM32 `Oz` gz | 283.9 KiB | N/A (bindgen) | Blood only |
| Native ELF / RSS | 1238.6 KiB / 2660 KiB | 2922.3 KiB / 5248 KiB | -58% ELF |
| LLVM Tests | 47/47 passed (3.29s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

A clean-room, performance-first implementation of **Casbin** (PERM: Policy, Effect, Request, Matchers) in pure **Blood `v0.0.26`**.

- **Zero capabilities (`caps: []`)**, **0 `unsafe`**, zero FFI, freestanding `wasm32-unknown-unknown` & LLVM native compatible.
- **Single pure first-party dependency:** Blood's official `regex` package (`caps: []`, `0 unsafe`) for linear-time `regexMatch`, `keyMatch2`–`keyMatch5`, `keyGet2`–`keyGet3`, and `globMatch`.
- **Performance-first architecture:**
  - Matchers and policy effects are pre-compiled **once** into a flat-arena AST (`CompiledMatcher`) with static `O(1)` request/policy field indices (`ReqField`, `PolField`, `ReqAttr`) — never re-parsed per `enforce` call.
  - Borrow-first policy evaluation scanning `view` slices of rules with zero rule cloning, plus zero-copy `view str` fast paths for `==`, `!=`, `g(...)`, and built-in matchers.
  - Immediate early-exit in effectors (`AllowOverride` stops on first allow, `DenyOverride` / `AllowAndDeny` stop on first deny, `Priority` / `SubjectPriority` stop on first non-indeterminate match).
  - `u32`-interned per-domain `RoleManager` graphs performing zero-string-clone BFS with depth cap (`max_hierarchy_level = 10`) and cycle protection.
  - HashDoS-resistant `std.SecureMap` indexing for policy deduplication (`O(1)`), role lookup, and section tables.

## Installation

Add `casbin` to your Blood package:

```sh
blood pkg add github:Blood-Libs/casbin@v0.2.0
```

Or declare it in `package.blood`:

```blood
Package {
    name: "my_app"
    caps: []
    deps: [
        Dep {
            name: "casbin"
            source: .Git { url: "https://github.com/Blood-Libs/casbin.git", tag: "v0.2.0" }
            caps: []
        }
    ]
}
```

## Quick Start

### 1. Basic ACL & RBAC with `enforce_ex`

```blood
let model_conf: str = """
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
"""

let policy_csv: str = """
p, alice, data1, read
p, bob, data2, write
p, data2_admin, data2, read
p, data2_admin, data2, write
g, alice, data2_admin
"""

let e: casbin.Enforcer = casbin.Enforcer.from_str(model_conf, policy_csv)?
assert e.enforce(["alice", "data2", "write"])?

let (allowed, rule) = e.enforce_ex(["alice", "data2", "read"])?
assert allowed
assert rule == ["data2_admin", "data2", "read"]
```

### 2. Multi-Tenant RBAC with Domains & Pattern Matching

```blood
let model_conf: str = """
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act

[role_definition]
g = _, _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act
"""

let policy_csv: str = """
p, admin, tenant1, data1, read
p, admin, tenant2, data2, write
g, alice, admin, *
g, bob, admin, tenant2
"""

let e: casbin.Enforcer = casbin.Enforcer.from_str(model_conf, policy_csv)?
e.set_domain_matching_fn("g", .Some(casbin.key_match))

assert e.enforce(["alice", "tenant1", "data1", "read"])?
assert e.enforce(["alice", "tenant2", "data2", "write"])?
assert !e.enforce(["bob", "tenant1", "data1", "read"])?
```

### 3. ABAC with Structured JSON Attributes & `eval(p.sub_rule)`

```blood
let model_conf: str = """
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub_rule, obj, act

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = eval(p.sub_rule) && r.obj == p.obj && r.act == p.act
"""

let e: casbin.Enforcer = casbin.Enforcer.from_str(
    model_conf,
    "p, r.sub.age >= 18 && r.sub.role == \"editor\", /articles, publish\n",
)?

let user: casbin.Value = casbin.Value.from_json("{\"name\": \"bob\", \"age\": 24, \"role\": \"editor\"}")?
assert e.enforce_values([user, casbin.Value.str("/articles"), casbin.Value.str("publish")])?
```

### 4. Programmatic Model Construction & Custom Functions

```blood
let m: casbin.Model = casbin.Model.new()
m.add_def("r", "r", "sub, obj, act")
m.add_def("p", "p", "sub, obj, act")
m.add_def("e", "e", "some(where (p.eft == allow))")
m.add_def("m", "m", "r.sub == p.sub && keyMatch2(r.obj, p.obj) && regexMatch(r.act, p.act)")

let e: casbin.Enforcer = casbin.Enforcer.new(move m)?
e.add_policy(["alice", "/orders/:id", "(GET)|(POST)"])
assert e.enforce(["alice", "/orders/42", "GET"])?
```

## Module Layout

| File | Responsibility |
|---|---|
| `error.blood` | `CasbinError` enum, diagnostic formatting, deterministic SipHash key helper |
| `value.blood` | Dynamic `Value` enum (`Null`, `Bool`, `Int`, `Float`, `Str`, `List`, `Object`), RFC 8259 JSON conversion (`Value.from_json`), borrow-first field lookup |
| `builtins.blood` | `key_match`, `key_get`, `key_match2`–`key_match5`, `key_get2`–`key_get3`, `regex_match`, pure IPv4/IPv6 CIDR `ip_match`, linear-time `glob_match` (+ fallible `try_*` forms) |
| `model.blood` | INI/PERM `.conf` parser (`Config.from_str`), `PolicyEffect`, `Assertion` with `SecureMap` dedup, `Model` |
| `adapter.blood` | Quoted CSV line parser/formatter, `load_policy_csv`, `load_filtered_policy_csv`, `export_policy_csv`, `CsvAdapter`, `PolicyFilter` |
| `role_manager.blood` | `u32`-interned per-domain `RoleManager`, depth-bounded BFS, role/domain pattern matching, iterative 3-color DFS `detect_cycle` |
| `matcher.blood` | Matcher lexer, recursive-descent parser, flat-arena `CompiledMatcher`, borrow-first evaluator, `eval(...)`, `CustomFn` dispatch |
| `enforcer.blood` | `Enforcer`, `EnforceContext`, early-exit effectors, priority/subject-priority sorting, full policy & RBAC management API |
| `lib.blood` | Package entry & version constant |

## Feature Parity vs `apache/casbin-rs` (`92de34b`)

| Feature Area | Status | Notes |
|---|---|---|
| PERM `.conf` INI parser (`r`, `p`, `g`, `e`, `m`, multi-line `\`, `#`/`;` comments) | Full | Handles multi-section definitions (`r2`/`p2`/`g2`/`e2`/`m2`) and inline comments outside string literals |
| Policy effectors (all 5 built-in effects + early-exit) | Full | `AllowOverride`, `DenyOverride`, `AllowAndDeny`, `Priority` (implicit + integer column), `SubjectPriority` |
| In-memory CSV policy adapter (quoted fields, BOM, filtered load, export) | Full | Atomic rollback on malformed CSV; RFC-style quoting round-trip |
| `RoleManager` (`u32`-interned, multi-tenant domains, depth cap, patterns) | Full | Role & domain pattern matching (`key_match`, `key_match2`, `wildcard_match`, custom `fn`), deletion justification |
| Cycle detection (`detect_cycles`, `detect_cycle`) | Full | Iterative 3-color DFS formatting `"a -> b -> a"`; BFS also cycle-safe |
| Matcher expressions & operators | Full | `==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `in [...]` / `in (...)`, `+`, `-`, `*`, `/`, `%`, `.field`, `[idx]` |
| Built-in functions (`keyMatch`..`5`, `keyGet`..`3`, `regexMatch`, `ipMatch`, `globMatch`, `eval`) | Full | Pure IPv4+IPv6+IPv4-mapped CIDR; linear-time glob & regex; bounded `eval` recursion |
| ABAC structured attributes | Full | `Value` objects/lists + `Value.from_json` + nested `r.sub.dept.level` + `eval(p.sub_rule)` |
| Enforcer API (`enforce`, `enforce_ex`, `enforce_ex_all`, `batch_enforce`, `enforce_with_matcher`, `enforce_with_context`) | Full | String slice fast path + `Value` slice ABAC path |
| Policy & RBAC Management API | Full | CRUD, atomic batches, filtered queries/removals, implicit roles/permissions/users |
| Custom matcher functions (`add_function`, `add_fallible_function`) | Full | Pure and fallible `fn([Value])` function pointers |
| File/DB adapters, async watchers, cached enforcer, logger | Out of core scope | Pure `caps: []` core; host I/O adapters can wrap `load_policy_csv` / `export_policy_csv` |

## Limitations & Phase-2 Candidates

- Because this core package guarantees `caps: []` and freestanding `wasm32-unknown-unknown` compatibility, filesystem (`FileAdapter`), database adapters, and network watchers are intentionally excluded; host applications read/write CSV strings via `load_policy_csv` and `export_policy_csv`.
- Custom functions use stateless Blood function pointers (`fn([Value]) -> Value` / `fn([Value]) -> Result<Value, CasbinError>`), since Blood `v0.0.26` does not store capturing closures inside structs.
- `CachedEnforcer` (LRU memoization layer) and large-policy inverted `MatcherIndex` are planned for a future release if workloads exceed tens of thousands of rules.

## Verification

```sh
blood check
blood test --engine vm
blood lint
```

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.2.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against upstream Rust crate using identical fixtures, identical FNV-1a 64-bit output checksums (`5098143389249137411`), ABBA interleaving, and `5×` liveness gates. Full harness and all 340 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 40-casbin Benchmark Workload (PERM RBAC-with-Domains Model/Policy Load + 200 Enforce Checks)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.038 ms/call | 1.209 ms/call | **Blood 31.45× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 2660 KiB | 5248 KiB | -49% |
| **Native ELF binary** (stripped release) | 1238.6 KiB | 2922.3 KiB | -58% |
| **Release build time** (cold) | 10.5s | 25.7s | 2.4× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 0.068 ms/call | N/A (not freestanding) | Only Blood runs freestanding |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 1015.0 KiB / **364.0 KiB** | N/A | Freestanding Blood only |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 665.6 KiB / **283.9 KiB** | N/A | Freestanding Blood only |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=47 executed=47 passed=47 failed=0 skipped=0 refused=0` (3.29s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 31.45× faster natively** (`0.038 ms` vs `1.209 ms`) and Blood runs **100% freestanding in WASM32** (`0.068 ms`, `283.9 KiB` `Oz` gz, `0` host imports), whereas upstream Rust crate fails freestanding `wasm32-unknown-unknown`, with `0 unsafe`, `caps: []`, -58% native ELF, and -49% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## License & Attribution

Licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
See [NOTICE.md](NOTICE.md) for upstream `apache/casbin-rs` attribution.
