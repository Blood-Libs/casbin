# Changelog

All notable changes to `casbin` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-31

### Performance
- **Matcher `FastPlan` + Flat `PolicyBucketIndex` (`matcher.blood`, `enforcer.blood`):** Static sound prefix analysis extracts exact `r.<col> == p.<col>` conjuncts ahead of any fallible expression and partitions `p` policies into an intrusive CSR/chain hash-bucket index preserving exact ascending policy row order (all 5 effectors + `enforce_ex` identical). Specialized zero-allocation loops handle `.None`, `.Role3`, `.Role2`, and `.AstNodes` remainders.
- **Pre-Resolved Role-ID & Bitset Transitive Closure Cache (`role_manager.blood`, `enforcer.blood`):** Pre-computes exact depth-bounded `u64` transitive reachability bitmasks (`N <= 64`) in `DomainGraph` with stack-buffered BFS (`[u64; 8]` visited, `[u32; 64]` queue for `N <= 512`), replaces `DomainGraph.name_to_id` with a zero-duplicate-clone flat intrusive hash index, and caches `(pol_dom_slot, pol_sub_id)` per indexed policy row with automatic `RoleManager.version` / `max_hierarchy_level` invalidation.
- **Zero-Allocation Hot `Enforcer.enforce` (`@budget(max_heap_allocs: 0)`):** Caches default `("r", "p", "e", "m", "g")` slots directly on `Enforcer`, uses word-at-a-time 64-bit keyed hashing (`casbin_hash_str`, `100%` bounds-proved) for private flat index tables, and eliminates every temporary string/map allocation on allow and deny requests.
- **Single-Pass Fused CSV & Policy Loading (`adapter.blood`, `model.blood`):** Fused line/field scanning in `load_policy_csv` skips `ptype` string allocation for `"p"`/`"g"`, pre-reserves policy and dedup capacity, replaces string-concatenated `encode_rule_key` dedup maps with flat intrusive rule hashing, and defers RBAC closure rebuilds during bulk `Enforcer.new` / `build_role_links` loading.
- **Verified Benchmarks (VM BIR on real `fixture.bin`, exact FNV-1a `5098143389249137411`):**
  - End-to-end `one_call`: `58,020,396` -> `1,720,343` net VM steps (**`33.73x` speedup**; library-only **`44.9x`**).
  - `200 x enforcer.enforce`: `~56,217,000` -> `327,117` VM steps (**`171.9x` speedup**, `0` heap allocs).
  - `Enforcer.from_str`: `~1,365,000` -> `955,401` VM steps (**`1.43x` speedup** including index & closure construction).

### Added
- Regression test `zero allocation enforce hot path and index coherence` proving `@budget(max_heap_allocs: 0)` across RBAC-with-domains, ACL, and RBAC allow/deny enforcement plus live mutation coherence.

## [0.1.0] - 2026-12-30

### Added
- Pure Blood `v0.0.26` Casbin PERM authorization engine (`caps: []`, `0 unsafe`, freestanding `wasm32-unknown-unknown` compatible).
- **PERM Model & INI Parser (`model.blood`):** Full `.conf` parser supporting `[request_definition]`, `[policy_definition]`, `[role_definition]`, `[policy_effect]`, `[matchers]`, numbered multi-section definitions (`r2`/`p2`/`g2`/`e2`/`m2`), `#`/`;` comments (preserving `#`/`;` inside string literals), `\` multi-line continuations, UTF-8 BOM stripping, and fluent programmatic construction (`Model.add_def`).
- **All 5 Policy Effectors with Immediate Early-Exit:** `some(where (p.eft == allow))`, `!some(where (p.eft == deny))`, `some(where (p.eft == allow)) && !some(where (p.eft == deny))`, `priority(p.eft) || deny` (implicit order + explicit integer `p.priority`), and `subjectPriority(p.eft) || deny` (cycle-safe subject hierarchy sorting).
- **In-Memory CSV Policy Adapter (`adapter.blood`):** Quoted CSV parsing (`""` escaping, empty fields, comments, UTF-8 BOM, CRLF), filtered loading (`PolicyFilter`), RFC-style CSV round-trip export (`export_policy_csv`), atomic rollback on malformed CSV, and O(1) HashDoS-safe rule deduplication via `std.SecureMap`.
- **High-Speed Interned RoleManager (`role_manager.blood`):** `u32`-interned per-domain directed role graphs (`DomainGraph`), zero-string-clone BFS traversal with `max_hierarchy_level` depth cap and cycle protection, multi-tenant domain isolation, role/domain pattern matching (`key_match`, `key_match2`, `wildcard_match`, custom `fn(str, str) -> bool`), deletion justification across pattern domains, and deterministic 3-color iterative DFS cycle detection (`detect_cycle`).
- **Pre-Compiled Flat-Arena Matcher Compiler & Borrow-First Evaluator (`matcher.blood`):** Compiled once per model load with static O(1) field indexing (`ReqField`, `PolField`, `ReqAttr`), zero-copy `view str` comparison and `g(...)` / built-in fast paths, full operator suite (`==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `in [...]` / `in (...)`, `+`, `-`, `*`, `/`, `%`, indexing), structured ABAC attributes (`Value` + `Value.from_json`), dynamic `eval(...)` rules with recursion depth cap, and extensible `CustomFn` registration.
- **Complete Built-in Matcher Function Suite (`builtins.blood`):** `keyMatch`, `keyGet`, `keyMatch2`, `keyGet2`, `keyMatch3`, `keyGet3`, `keyMatch4` (consistent repeated `{id}` captures), `keyMatch5` (query-string stripping), `regexMatch` (via Blood's official pure `regex` package), pure IPv4 + IPv6 + IPv4-mapped CIDR `ipMatch`, and linear-time `globMatch` (`*`, `**`, `?`, `[...]`, `{a,b}`).
- **Full Enforcer & RBAC API (`enforcer.blood`):** `Enforcer.from_str`, `enforce`, `enforce_values`, `enforce_ex`, `enforce_ex_all`, `batch_enforce`, `enforce_with_matcher`, `enforce_with_context`, full policy/grouping CRUD, and full RBAC management (`get_roles_for_user`, `get_users_for_role`, `has_role_for_user`, `add_role_for_user`, `delete_role_for_user`, `get_permissions_for_user`, `get_implicit_roles_for_user`, `get_implicit_permissions_for_user`, `get_implicit_users_for_permission`).
- Comprehensive unit, integration, upstream example, and `std.Tape` property test suites.
