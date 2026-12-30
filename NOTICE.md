# Third-Party Notices and Attribution

This package (`casbin`) is an independent, clean-room implementation of the
Casbin PERM authorization engine written in pure Blood (`v0.0.26`).

## Upstream Reference Studied

### `apache/casbin-rs`
- **Repository:** <https://github.com/apache/casbin-rs>
- **Commit Studied:** `92de34bf9cbccc271fda61057ba24728846c597e`
- **License:** Apache License, Version 2.0 (`Apache-2.0`)
- **Original Notice:**
  > Apache Casbin (Incubating)
  > Copyright 2026 The Apache Software Foundation
  >
  > This product includes software developed at
  > The Apache Software Foundation (https://www.apache.org/).
  >
  > Portions of this software were originally developed by the Casbin project.
- **Scope Studied:** PERM `.conf` INI parser (`config.rs`, `default_model.rs`), CSV policy parsing and quoting (`util.rs`, `adapter/`), policy effectors (`effector.rs`), role hierarchy and pattern matching (`rbac/default_role_manager.rs`), cycle detection (`detector.rs`), built-in matcher functions (`model/function_map.rs`), enforcement and priority/subject-priority semantics (`enforcer.rs`), RBAC management APIs (`rbac_api.rs`), and official example models/policies (`examples/`).

## Dependencies

- **`regex`** (Blood official first-party package, `caps: []`, `0 unsafe`) — used for `regexMatch`, `keyMatch2`–`keyMatch5`, `keyGet2`–`keyGet3`, and `globMatch`.

## Independent Port Notice

All Blood source files in this repository are authored natively in pure Blood
(`caps: []`, `0 unsafe`, zero FFI, freestanding `wasm32-unknown-unknown` compatible).
No Rust source code or compiled artifacts from the upstream repository are
included in this package.
