# Changelog

All notable changes to `casbin` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
