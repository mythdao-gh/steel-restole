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

## Backend toolchains

- **risc0** (root workspace, stable): `risc0-zkvm` 3.2.x, r0vm 3.2.0 (`rzup`), guest target
  `riscv32im-risc0-zkvm-elf`; the guest crate has its own `.cargo/config.toml`
  (`getrandom_backend="custom"`).
- **Ziren** (`backends/ziren`, a **separate workspace** — nightly + the `zkm` toolchain):
  `zkm-zkvm` requires `#![feature(asm_experimental_arch)]`, so it cannot build on stable
  and is kept out of the root workspace. Setup:
  - Install the Ziren toolchain via `zkmup` (local `~/.zkm-toolchain`), and link it as a
    rustup toolchain named `zkm` (which `zkm-build` invokes to compile the guest ELF):
    `rustup toolchain link zkm ~/.zkm-toolchain/rust-toolchain-<host>-<date>`.
  - Build/test with nightly: `RUSTUP_TOOLCHAIN=nightly-2026-09-17 cargo test -p zkm-guest-methods`.
  - Guest target: `mipsel-zkm-zkvm-elf` (zkMIPS), ELF embedded via `zkm-build` +
    `include_elf!`.
  - Ziren's guest stdlib links `std` (its crates use `std::io`), so the Ziren backend uses
    `steel-core` in `std` mode, not `no_std`.
- **Airbender** (`backends/airbender`, a **separate workspace** — nightly + `build-std`):
  pinned to `airbender-platform` `v0.4.0` (which pins `zksync-airbender` `v0.7.0`).
  - Guest target `riscv32im-risc0-zkvm-elf` with `build-std`; builds with
    `RUSTUP_TOOLCHAIN=nightly-2026-08-18`.
  - The oracle transport uses Airbender's **memory-based query protocol**
    (`riscv_transpiler::oracle`): the guest writes a query ID + the guest address of the framed
    request to the non-determinism CSR (`0x7c0`), and the host's `OracleQueryProcessor`
    (`steel-airbender-host::EthOracleProcessor`) reads it through `QuerierMemory` and appends
    the framed reply. `TranspilerRunner::run_with_source(GuestSource::new(inputs, dispatcher))`
    wires it into the executor.
  - Test: `RUSTUP_TOOLCHAIN=nightly-2026-08-18 cargo test -p steel-airbender-methods`.
  - Host builds on macOS only with `airbender-host`'s `default-features = false` (the default
    `gpu-prover` feature needs CUDA).
  - Circuit-definition crates (`keccak_special5`, `circuit_common`, `prover`, `setups`) are
    built with `debug = 0`: LLVM's DWARF emitter SIGBUSes on their huge const arrays at
    `debuginfo=2`.
  - **Journal mapping**: Airbender's provable public output is registers `x10..x17`
    (8 words = 32 bytes) while `Steel.sol`'s journal is 96 bytes, so the Airbender journal is
    the binding `keccak256(commitment.abi_encode())` (8 little-endian words), see
    `steel_airbender_core::journal_words`; `journal_bytes` still exposes the full ABI journal.
