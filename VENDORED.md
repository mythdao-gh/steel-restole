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
- **Base (OP-stack) chain specs.** `BASE_MAINNET_CHAIN_SPEC` (8453) and
  `BASE_SEPOLIA_CHAIN_SPEC` (84532) are added as *projections* of upstream
  `risc0-op-steel`'s OP fork ladder onto the Ethereum `SpecId` ladder, using the
  same `OpSpecId::into_eth_spec()` mapping at the same timestamps
  (Bedrock→Merge, Canyon 1_704_992_401→Shanghai, Ecotone 1_710_374_401→Cancun,
  Isthmus 1_746_806_401→Prague, Azul 1_779_386_400→Osaka), with matching
  `has_eip4788`/`has_eip2935` flags. Their `configID`s are this crate's own
  spec digests (`0xacdf350b…0408` mainnet, `0x202282df…de69` Sepolia), pinned in
  `crates/steel-core/src/ethereum.rs` and in `contracts/src/Steel.sol`'s
  `ChainSpec.configID` — they differ from upstream `risc0-op-steel`'s
  `BASE_MAINNET_CHAIN_SPEC.digest()` because that hashes an `OpSpecId` ladder
  (discriminants 100..=109) where ours hashes Ethereum `SpecId`s:
  - upstream OP Base mainnet: `0xd16332d74ced8e4fa1cc0810be6d01ea607018745cba80c230a4b79498c513ef`
  - upstream OP Base Sepolia: `0x3519660d6ecbd34367740f5ca18449cba8b389594f69f177bbf21c46e505c61e`

  Both are recomputed from scratch in `steel-core`'s
  `spec_digest::upstream_op_digest_is_reproducible` test (and match upstream's
  own test constants), and the no-mixing rule is asserted in Rust
  (`base_projected_digests_differ_from_upstream_op_specs`) and on-chain
  (`Steel.ChainSpec.UPSTREAM_OP_BASE_*_CONFIG_ID`, which `configID()` does not
  accept). Pin one set or the other; a proof from a real `risc0-op-steel` Base
  prover will not validate against the projected digest. Known OP-stack gaps this projection does
  not model: Base's RIP-7212 `P256VERIFY` (0x100) is active from Fjord, but the
  Ethereum ladder only enables it at Osaka; full OP-stack support means
  vendoring `risc0-op-steel` (`OpSpecId`/`OpEvmFactory`/`OpBlockHeader`) and
  making the state oracle generic over `EvmFactory`.

## Authenticating a journal (read this before consuming one on-chain)

`Steel.validateCommitment` validates the 96-byte commitment `(id, digest, configID)`
against `BLOCKHASH` — the **block**. It says nothing about bytes after it. A journal
arrives as **calldata**, so a verifier that does `validateCommitment(journal[..96])`
then `abi.decode(journal[96..])` is **forgeable**: an attacker pairs any recent
block's (public) commitment with a fabricated tail claiming any repo/ref/anchor/commit.

A journal with a tail (e.g. the blob-git read in `crates/steel-guest-test`) needs
**both** checks, receipt first:

1. **receipt** — the zkVM receipt (`seal` + `imageId`) proves a guest of that image
   committed exactly these journal bytes;
2. **commitment** — the journal's block is real and inside the EIP-2935 window.

Upstream Steel's `examples/erc20-counter/contracts/src/Counter.sol` is the reference:
`VERIFIER.verify(seal, IMAGE_ID, sha256(journalData))` then
`Steel.validateCommitment(...)`. Pass the journal as **bytes** (not a digest):
risc0 commits `sha256(journal)` while Airbender commits `keccak256(journal)` as 8
words, so the digest belongs in the per-backend adapter. A zero `imageId` must fail
closed.

Tests built only from honest journals do not catch this — add an explicit negative:
a real commitment plus a fabricated tail must be refused. (This was found in
mythdao-gh/blobgit's `BlobGitVerifier` (originally prawna's): `validateCommitment` + `abi.decode(tail)` was
forgeable until it took an `imageId`/seal and verified the receipt. See `PORTING.md`
§3 for the full write-up.)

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

## Conformance harness (`conformance/`)

`steel-conformance` pins one fixture set and one expected journal per fixture so every backend
can be checked against the same bytes:

- Fixtures: `conformance/fixtures/<name>.postcard` — postcard-encoded `EthEvmInput`s, encoded from
  the checked-in Sepolia testdata (`crates/steel-core/testdata/*.json`): a **Beacon** (V1), a
  **History** (V1) and an **EIP-2935 history** (V0) commitment.
- Expected journals: `conformance/fixtures/<name>.journal` — the 96-byte `Steel.sol` ABI journal
  each fixture must produce (hex, one line). Regenerate with
  `UPDATE_FIXTURES=1 cargo test -p steel-conformance`.
- Reference test (`conformance/tests/fixture_reference.rs`) asserts the host-side
  `into_env` + conformance app (`IERC20::balanceOf(0)` on Sepolia USDT) produces that journal, and
  that **both** codecs round-trip to the same journal and call result (postcard + CBOR).
- Each backend has a `conformance` guest binary consuming the fixture (codec selector + input
  bytes) and a `tests/conformance.rs` asserting the expected journal, on both codecs:
  - risc0: `cargo test -p risc0-guest-methods --test conformance`
  - Ziren: `RUSTUP_TOOLCHAIN=nightly-2026-09-17 cargo test --release -p zkm-guest-methods --test conformance`
  - Airbender: `RUSTUP_TOOLCHAIN=nightly-2026-08-18 cargo test -p steel-airbender-methods --test conformance`
- Solidity side: `contracts/test/Steel.t.sol` gained `test_ConformanceJournal_*` cases that decode
  the recorded journals and drive `Steel.sol` with them.
- Foundry submodules: `lib/forge-std` (`0844d7e`, v1.15.0) and `lib/openzeppelin-contracts`
  (`5fd1781`, v5.6.1) are the upstream-pinned submodule commits.
  `test_ValidateCommitment_V0_Block_TooOld` rolls 9000 blocks (not 300) because under Prague
  (EIP-2935) the history-storage ring buffer holds 8191 block hashes, so "too old" lies outside
  that window rather than outside `BLOCKHASH`'s 256.

## Governance package (G-8)

`lib/governance` is a **git submodule** of the standalone
[`mythdao-gh/governance`](https://github.com/mythdao-gh/governance) repository
(split out of `eth/utils/governance`): `MultiBeacon`, `GovernedProxy`, the five
governance structures, `Initializable7201`, `IGovernanceAuthority`, `AuthVote`,
`Committee`, `GovernanceExecutor`.

- **Submodule**: `lib/governance` -> `https://github.com/mythdao-gh/governance`.
- **Pinned commit**: `14105933cc78fec5df00353d79aa132a60d13428`
  (`main`; repo hygiene only vs the split — untracked forge build output).
- **Remapping**: `governance/=../lib/governance/src/` (`contracts/foundry.toml`).
- **Normative spec**: `lib/governance/spec/SPEC-governance.md`.
- **Used by**: `BatchHard` (a core behind a `GovernedProxy` over the `MultiBeacon`
  id `steel.BatchHard` = id 0), `BatchHardFactory` (deploys the proxy per
  instance), and `contracts/test/BatchHard.t.sol`.
- **Init**: `git submodule update --init --recursive` alongside `lib/forge-std`
  and `lib/openzeppelin-contracts` (the only three submodules).

Not wrapped (immutable by design — nothing to govern; a structure over them would
be a proof-acceptance backdoor): `CallProofVerifier`, `DirectVerifier`,
`ZkVerifier`, `CallProofDirect`, `LightClientAnchor`, `Steel.sol` libraries,
`BatchHardFactory` (stateless deployer), abstract `OpSteel`.
