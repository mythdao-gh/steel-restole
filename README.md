# steel-restole

zkVM-generic port of [Steel](https://boundless-xyz.github.io/steel/risc0_steel/ethereum/):
the **same Ethereum commitment-validation layer** runs on risc0, Ziren (zkMIPS) and Airbender
(RISC-V), with a documented seam where new hash-based zkVMs plug in.

Query Ethereum state from inside a zkVM guest, validate EIP-1186 storage proofs against a
committed block hash, execute view calls with `revm`, and commit a 96-byte `Commitment`
(`(uint256 id, bytes32 digest, bytes32 configID)`) that the on-chain `Steel.sol` verifier
checks. **No host preflight**: the guest pulls chain state through the VM via a state oracle.

## Layout

```text
crates/steel-core/      vendored zkVM-agnostic Steel v3 core (no zkVM deps)
crates/steel-guest-test/ shared demo + conformance app logic for guests
crates/steel-blobgit/    permanent guest app: prove a BlobGit repo's refs + anchor at a block
crates/steel-callproof/  permanent guest app: prove calls + returns (arbitrary gas; segmented calldata)
crates/steel-*/          each is a reusable service (not an example); see the crate docs
backends/risc0/         risc0 backend (stable toolchain, in the root workspace)
backends/ziren/         Ziren (zkMIPS) backend (separate workspace, nightly)
backends/airbender/     Airbender (RISC-V) backend (separate workspace, nightly)
backends/sp1/           SP1 backend (separate workspace; prefetched oracle protocol)
conformance/            pinned fixture set + expected 96-byte journals
contracts/              Steel.sol + CallProof.sol + Foundry tests (Base configIDs; see VENDORED.md)
PORTING.md              the backend plug-in contract ("how to plug in a new zkVM")
VENDORED.md             upstream pin, vendored deltas, backend toolchains
PLAN.md                 the working plan and its phase history
```

## Status matrix

| | risc0 | Ziren (zkMIPS) | Airbender (RISC-V) |
| --- | --- | --- | --- |
| Guest target | `riscv32im-risc0-zkvm-elf` | `mipsel-zkm-zkvm-elf` | `riscv32im-risc0-zkvm-elf` |
| Toolchain | stable + r0vm 3.2 | nightly-2026-09-17 + `zkm` | nightly-2026-08-18 + `build-std` |
| Oracle channel | `slice_io` syscall (chunked, 1024 B frames) | runtime hook on fd 100 | non-determinism CSR `0x7c0` query protocol |
| Oracle codec | CBOR (default) / postcard | CBOR (default) / postcard | CBOR (default) / postcard |
| Journal | 96-byte `Steel.sol` ABI | 96-byte `Steel.sol` ABI | 8-word `keccak256` binding of the ABI journal |
| keccak256 | accelerated (patched `tiny-keccak`) | pure Rust | pure Rust |
| sha256 | accelerated (patched `sha2`) | pure Rust | pure Rust |
| Oracle flow (state oracle, no preflight) | ✅ block (V0) | ✅ block (V0) | ✅ block (V0) |
| Conformance: block + beacon + history inputs | ✅ | ✅ (release) | ✅ |
| Consensus (V2) | ✗ (unsupported in Steel.sol) | ✗ | ✗ |
| Base (8453) / Base Sepolia (84532) chain spec | ✅ projected OP ladder | ✅ | ✅ |

The state oracle protocol v1 commits **block (V0)** commitments; the conformance harness
exercises all three input kinds (block V0, beacon V1, beacon history V1) through the direct
`EthEvmInput::into_env` path on every backend.

**Base** is an OP-stack chain; `BASE_MAINNET_CHAIN_SPEC`/`BASE_SEPOLIA_CHAIN_SPEC`
are upstream `risc0-op-steel`'s OP fork ladder projected onto the Ethereum spec
ladder (same timestamps via `OpSpecId::into_eth_spec()`), so the state oracle and
guest work on Base unchanged. The projection does not model OP precompile diffs
(Base's RIP-7212 `P256VERIFY` from Fjord vs. Osaka on the Ethereum ladder) and
uses this crate's own configID digests. See `VENDORED.md`.

Ziren and Airbender guests currently hash in pure Rust: the oracle/commitment paths are
complete and verified, but a VM precompile (Ziren `keccak_sponge` / Airbender
`keccak_special5`) is a cycle-count optimisation that is not yet wired.

## Quick start

```sh
# core reference: fixtures + expected journals (host-side, no zkVM needed)
cargo test -p steel-conformance

# risc0 backend (root workspace)
cargo test -p risc0-guest-methods           # oracle E2E + conformance
cargo test --workspace --features steel-core/host

# Ziren backend (separate workspace; the CPU executor is ~10x slower in debug)
cd backends/ziren
RUSTUP_TOOLCHAIN=nightly-2026-09-17 cargo test --release -p zkm-guest-methods

# Airbender backend (separate workspace)
cd backends/airbender
RUSTUP_TOOLCHAIN=nightly-2026-08-18 cargo test -p steel-airbender-methods

# on-chain: recorded journals drive Steel.sol
cd contracts && forge test
```

> **Consuming a journal on-chain?** `Steel.validateCommitment` authenticates the
> *block*, not the journal bytes. A journal arrives as calldata, so a tail appended
> after the 96-byte commitment is attacker-supplied until the zkVM receipt
> (`seal` + `imageId`) proves a guest committed exactly those bytes. Verify the
> receipt first, then the commitment. See `PORTING.md` §3 and `VENDORED.md`.

## How the state oracle works

1. `init(chain_spec, block)` resolves the commitment block header + `Commitment`.
2. The app runs against a recording revm database; each state miss is a query to the host
   (raw values, no proofs).
3. `finalize()` fetches the proof-carrying `EthEvmInput` for exactly the served access set
   and validates every proof against the committed header.
4. The app re-runs against the validated environment and the commitment is committed.

All oracle responses are untrusted: proofs are validated before use, so a lying host either
fails validation or produces different committed results.

See [`PORTING.md`](PORTING.md) for the backend contract and the traps (frame limits,
blocking the runtime, journal bindings, hash acceleration patches).
