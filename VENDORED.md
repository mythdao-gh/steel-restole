# Vendored sources

`crates/steel-core` and `contracts/` are vendored from
[boundless-xyz/steel](https://github.com/boundless-xyz/steel).

- **Upstream commit**: `f6fc6297c938d7acc0563337da136d034c3cb67b`
  (`feat: Add SyncEnv trait for shared host/guest contract call logic (#98)`,
  past release tag `v3.0.0` = `4cc2736`).
- **Vendored**: 2026-12-24, from the local clone at `~/Code/3rdparty/steel`
  (upstream GitHub repo was unavailable/404 at vendor time; crates.io
  `risc0-steel` ≥ 0.11.2 is a tombstone and 0.11.1 is ancient).
- **Local backup of the clone**: `~/Code/3rdparty/steel.git-fast-export-488c0ea590fc0e57.gz`.
- **License**: Apache-2.0 (see `LICENSE`, unchanged from upstream).

## Local changes vs upstream

- Crate renamed `risc0-steel` → `steel-core`; version reset to `0.0.1`
  (unpublished under this name; upstream ≥ 2.3.0 was never published to crates.io).
- Doc-comment crate references renamed accordingly; `README.md` replaced.
- Upstream `crates/op-steel` is intentionally not vendored yet (follow-up).

Dependency versions in the workspace `Cargo.toml` track the upstream workspace at
the pinned commit (alloy 2.0 / revm 38 / alloy-trie 0.8 / lighthouse-types
`ca16245...`).
