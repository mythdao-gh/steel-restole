# PORTING.md — plugging a new zkVM into `steel-restole`

`steel-core` contains **no zkVM dependencies**. All VM-specific code lives in a backend:
a *guest glue* crate (linked into the guest program) and a *host harness* crate (wired into
whatever executes/proves the guest).

This document is the complete backend contract: what a new zkVM must provide, and how the
three reference backends (`risc0`, `ziren`, `airbender`) satisfy it.

---

## The seam map

```text
┌──────────────────────── guest program (per zkVM) ─────────────────────────┐
│  app code (steel-guest-test / your own)                                    │
│        │                                                                   │
│        ▼                                                                   │
│  steel-core: EthOracleEnv<Transport, Codec>                                │
│    · oracle protocol (OracleQuery / OracleResponse, serde)                 │
│    · recording OracleDb (revm Database) → finalize() → validated EvmEnv     │
│        │                          │                                        │
│        │  OracleTransport         │  commitment.abi_encode() → journal     │
└────────┼──────────────────────────┼────────────────────────────────────────┘
         ▼                          ▼
   backend guest glue          journal commit
   (one roundtrip fn)          (VM public outputs)
         │
         ▼  guest ↔ host channel (the only VM-specific IO)
   backend host harness  ←→  steel-core::host::EthOracle (RPC provider)
```

A backend implements exactly **four** things:

1. **Oracle transport** (guest side) — `impl OracleTransport for MyTransport`
2. **Host harness** — answer the guest's oracle queries from an RPC provider
3. **Journal commit** — put the 96-byte ABI journal into the VM's public output
4. **Guest program** — the binary that runs record → finalize → re-execute → commit

Everything else (serde of the protocol, proof validation, revm execution, commitment
construction, the `Steel.sol` ABI) is shared in `steel-core`.

---

## 1. Oracle transport (guest side)

`steel-core`'s oracle protocol ([`crates/steel-core/src/oracle.rs`](crates/steel-core/src/oracle.rs)):

```rust
pub trait OracleTransport {
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, OracleError>;
}
```

`request` is an encoded `OracleQuery`, the returned bytes an encoded `OracleResponse`. The
backend's job is a **reliable, byte-exact** request/response channel between guest and host.

```rust
// guest glue, e.g. backends/risc0/core/src/lib.rs
impl OracleTransport for Risc0OracleTransport {
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, OracleError> { /* ... */ }
}
```

### Shape of the protocol

| Query | Response |
| --- | --- |
| `Init { block }` | header + `Commitment` (guest checks `commit.digest == header.seal()` and `configID == chain_spec.digest()`) |
| `Basic(address)` | nonce, balance, code |
| `Storage { address, index }` | `U256` |
| `BlockHash(number)` | `B256` |
| `Logs(filter)` | `Vec<Log>` |
| `Finalize` | full `EthEvmInput` (proof-carrying) for the served access set |

### What "byte-exact" demands (the traps)

Each VM's channel has its own limits. Check them before writing the transport:

- **Frame size.** risc0's `send_recv_slice` caps a single `ecall_read` at `MAX_IO_BYTES`
  (1024), and **silently zero-fills** the tail of larger responses. A `Finalize` response
  carries a full `EthEvmInput` (kilobytes), so the transport must chunk it (see
  `backends/risc0/core`: frame 0 = request → `n_chunks`; frame 1 = chunk-size list; frames
  2.. = raw chunk bytes).
- **Zero-fill vs truncation.** A zero-filled tail is the worst kind of corruption: small
  responses look fine, and a zero-filled CBOR/JSON tail decodes as integer `0` — this was
  misread for months as "CBOR can't encode unit-variant enums". Verify byte-exactness with a
  round-trip test before blaming the codec.
- **Addressing large payloads.** If the VM gives the host read access to guest memory
  (Ziren hooks, Airbender `QuerierMemory`), pass the payload *by address* instead of shifting
  words through registers.
- **Error surfaces.** A transport failure must be a graph error (the guest must not accept a
  short or corrupted reply).

### Codec

`OracleCodec` (in `steel-core`) is pluggable: `CborCodec` (production default, canonical,
`no_std`-friendly) and `PostcardCodec` (compact; used in tests/conformance fixtures). A
backend may substitute any codec — including the VM's native serde API — but the
**guest and host must agree**.

---

## 2. Host harness

A host harness answers the guest's queries against an RPC provider. `steel-core::host::EthOracle`
does all the work (records the served access set, builds the proof-carrying `EthEvmInput` on
`Finalize`); the backend just wires it to its VM's channel.

```rust
// e.g. backends/risc0/host/src/lib.rs
pub struct EthOracleRisc0<P: Provider<Ethereum> + Clone + 'static> { /* ... */ }

impl<P: ...> EthOracleRisc0<P> {
    pub fn new(provider: P, chain_spec: EthChainSpec) -> Self { /* Handle::current() */ }
    pub fn install(self, builder: &mut ExecutorEnvBuilder<'_>) -> Result<()> { /* io_callback */ }
}
```

Per-VM wiring observed in the reference backends:

| Backend | VM channel | Host wiring |
| --- | --- | --- |
| risc0 | `declare_syscall!` + `env::send_recv_slice` | `ExecutorEnvBuilder::io_callback(name, closure)` (chunk state in a `RefCell`) |
| Ziren | `io::write(fd, req)` / `io::read_vec()` | `ZKMContextBuilder::hook(fd, FnMut(HookEnv, &[u8]) -> Result<Vec<Vec<u8>>>)` (must be `Send + Sync` → `Arc<Mutex<..>>`) |
| Airbender | non-determinism CSR `0x7c0` query protocol | `OracleQueryProcessor::process_memory_query`; guest = `GuestSource::new(inputs, QueryDispatcher)` + `runner.run_with_source(...)` |

### Do not block the runtime

`EthOracle` uses tokio internally. When the callback runs inside a runtime context,
wrap each `block_on` in `tokio::task::block_in_place` (both in the host harness and, for the
upstream-provided paths, in `steel-core/src/host/db/provider.rs`).

### `Send + Sync`

Some VMs run hooks across worker threads (Ziren). Keep `EthOracle` behind
`Arc<Mutex<..>>` there. risc0's `io_callback` closure is single-threaded (`Rc<RefCell<..>>`).

---

## 3. Journal commit

The journal is the **96-byte `Steel.sol` ABI encoding** of the commitment:
`(uint256 id, bytes32 digest, bytes32 configID)` — `commitment.abi_encode()`.

```rust
pub fn commit_journal(commitment: &Commitment) {
    risc0_zkvm::guest::env::commit_slice(&commitment.abi_encode());
}
```

### When the VM's public output is too small

Airbender's provable public output is 8 words (32 bytes) — too small for 96 bytes. In that
case commit a documented **binding**:

```rust
// backends/airbender/core/src/lib.rs
pub fn journal_words(commitment: &Commitment) -> [u32; 8] {
    // keccak256(commitment.abi_encode()) as 8 little-endian words
}
```

`journal_bytes(commitment)` still exposes the full ABI journal for cross-backend comparison.
Every backend's binding must be documented and deterministically re-derivable off-chain.

### Authenticating a journal on-chain: the commitment is NOT enough

`Steel.validateCommitment` checks the 96-byte commitment against `BLOCKHASH` — the *block*.
It says nothing about any bytes after it. A journal arrives as **calldata**, so an attacker can
pair any recent block's (public) commitment with a **fabricated tail** and a verifier that does
`validateCommitment(journal[..96])` then `abi.decode(journal[96..])` will **accept a forgery**.

Any journal that carries more than the commitment (e.g. `steel-guest-test`'s blob-git read,
which appends `abi_encode_params(repoId, anchorRoot, refNames, commits, blobHashes)`) must
authenticate the journal bytes themselves with the zkVM receipt (`seal` + `imageId`) — the two
checks are complementary:

1. **receipt** — a guest of `imageId` committed exactly these journal bytes;
2. **commitment** — the journal's block is real and inside the EIP-2935 window.

Put the receipt check **first**, so a forged tail reverts before touching `BLOCKHASH`. Upstream
Steel's `examples/erc20-counter/contracts/src/Counter.sol` is the reference shape:

```solidity
bytes32 journalHash = sha256(journalData);
VERIFIER.verify(seal, IMAGE_ID, journalHash);       // authenticates the journal bytes
require(Steel.validateCommitment(commitment), ...); // authenticates the block
```

Pass the journal as **bytes**, not a digest: risc0 commits `sha256(journal)` while Airbender
commits `keccak256(journal)` as 8 words, so the digest computation belongs in the per-backend
adapter. A zero `imageId` must fail closed.

A test suite built only from honest journals will not catch this — the forgery case needs an
explicit negative test (a real commitment + a fabricated tail must be refused).

### Segmented calldata in a journal: show some segments, hide the rest

A call-proof journal (see `crates/steel-callproof` and `contracts/src/CallProof.sol`) carries
each call's calldata **partitioned into segments**. A request names the byte spans to *show*
(`CallRequest::reveal`); the guest splits the calldata at exactly those spans, commits the named
spans with their bytes, and commits the gaps **by hash only** (kept in-proof). The segment table
is contiguous and covers the whole calldata.

The point is ERC-1271 and anything signature-shaped: the consumer needs the calldata *head*
(`isValidSignature`'s selector + digest) and the magic return value, while the **signature** —
kilobytes of a WOTS+C signature, or a nested proof blob — need never reach calldata. One journal
may hold many such calls, so one receipt **aggregates signatures**: N verifications, each run
in-proof at full size, and the chain pays only for N shown heads.

Hiding a segment does not weaken the binding: the receipt authenticates the journal
(image ⇒ these exact segment hashes), and the guest's code is what splits the calldata and hands
it to the EVM, so a hidden segment's `hash` is the digest of the bytes that were actually
executed. A shown segment's `data` is length- and hash-checked on decode, and a fully-shown call
is re-hashed against `callDataHash`. A call with any hidden segment is *not* re-hashed as a whole
(the guest never concatenates it); its binding rests on the receipt plus the per-segment hashes.

On-chain: `CallProofVerifier.requireSegmentReturn` / `requireShownSegmentReturn` match a call by
`(target, segmentIndex, segmentHash)` rather than by the whole `callDataHash`, so the signature
can stay hidden. `docs` note: `SegmentsLengthMismatch`/`SegmentNotContiguous` et al. in
`CallProof.decode` make a malformed partition revert rather than silently truncate.

---

## 4. Guest program

The canonical guest (see `backends/*/methods/guest/src/main.rs`) runs:

```rust
let mut oracle_env = backend::init(chain_spec, OracleBlockId::Number(block))?;  // Init
let recorded = app(&mut oracle_env, contract)?;                                 // recording pass
let mut env = oracle_env.finalize()?;                                           // Finalize → validate
let validated = app(&mut env, contract)?;                                       // re-execute
assert_eq!(recorded, validated);
backend::commit_journal(env.commitment());
```

Why two passes: the recording pass lets the app execute with lazily-served raw state; the
host records what it served; `finalize()` fetches the proof-carrying input for exactly that
access set and `into_env` validates every proof against the committed header; the second
pass executes against validated state. The journal always reflects **validated** state.

### Backend entry conventions

| Backend | Entry | Notes |
| --- | --- | --- |
| risc0 | `risc0_zkvm::guest::entry!(main);` + `#![no_main]` | `env::read` / `commit_slice` |
| Ziren | `zkm_zkvm::entrypoint!(main);` + `#![no_std] #![no_main]` | `io::read` / `commit_slice`; guest links `std` so `steel-core` uses its `std` feature |
| Airbender | `#[airbender::main] fn main() -> [u32; 8]` + `#![no_main]` | `airbender::guest::read`; returns the 8 output words |

---

## Hash acceleration checklist

keccak256 dominates (MPT proofs, header/tx/receipt hashing); sha256 is needed for beacon SSZ
(`tree_hash`). Per backend:

| Backend | keccak256 | sha256 |
| --- | --- | --- |
| risc0 | **accelerated** — `alloy-primitives` feature `tiny-keccak` + `[patch.crates-io] tiny-keccak` (risc0 tag) | **accelerated** — `[patch.crates-io] sha2` (risc0 tag) |
| Ziren | pure Rust (`sha3 0.11`) | pure Rust |
| Airbender | pure Rust (`tiny-keccak`) | pure Rust |

When porting: enable the VM's precompile for both, and pin the patched crate **in the guest
crate's own `[patch.crates-io]`** (patches do not cross a separate guest workspace lockfile).
Confirm the patched version matches the resolved version in the guest `Cargo.lock`.

---

## Guest workspace / toolchain notes

Backend guests generally cannot live in the root workspace:

- risc0: guest crate has its own empty `[workspace]` (risc0-build runs `cargo metadata`
  inside it); needs its own `.cargo/config.toml` for `getrandom_backend="custom"`.
- Ziren: separate workspace (nightly + the `zkm` toolchain + `mipsel-zkm-zkvm-elf` target).
- Airbender: separate workspace (nightly + `build-std` + `riscv32im-risc0-zkvm-elf`).
  When a build script shells out to cargo for the guest, **clear `CARGO_ENCODED_RUSTFLAGS`
  and `RUSTFLAGS`** so the guest's `.cargo/config.toml` rustflags (`passes=lower-atomic`) apply.

---

## Adding a backend — checklist

1. `backends/<vm>/core` — `impl OracleTransport`; `init()`; `commit_journal()` (or a journal binding).
   Add `steel-core` with `codec-cbor` (default) and expose `codec-postcard` as a feature.
2. `backends/<vm>/host` — a harness wrapping `steel-core::host::EthOracle` on the VM's
   guest↔host channel; provider + chain spec in, `install(...)` on the VM's executor builder.
3. `backends/<vm>/methods` — build/package the guest; one `oracle_e2e` test (anvil, no
   preflight) and one `conformance` test (pinned fixtures from `conformance/`).
4. Guest binary — record → finalize → re-execute → commit journal.
5. Hash acceleration — patch the guest crate for keccak/sha256 (or document the pure-Rust
   fallback cost).
6. `VENDORED.md` — record the toolchain, target triple and patch table.

## Verifying a new backend

```sh
# 1. reference: fixtures and expected journals (host-side)
cargo test -p steel-conformance

# 2. your backend's oracle flow (no host preflight)
#    (per backend: see backends/<vm>/methods/tests/oracle_e2e.rs)

# 3. cross-zkVM conformance: same fixture bytes → same 96-byte journal
#    (per backend: see backends/<vm>/methods/tests/conformance.rs)

# 4. on-chain: recorded journals drive Steel.sol
cd contracts && forge test
```

---

## Backend 4: SP1 (prefetched oracle, no hook)

SP1's guest input is a **pre-filled buffer** (`SP1Stdin`): the guest reads (`sp1_zkvm::io::read` /
`read_vec`), and there is no guest->host callback the way risc0's `send_recv_slice` or Ziren's
runtime hook provides. (SP1 v6.10 exposes a `HookRegistry` on its executor context, but the
executor in that release does not dispatch custom file descriptors, so a hook cannot carry the
steel oracle.)

SP1 therefore runs the oracle protocol **pre-fetched** (`backends/sp1`):

1. **preflight (host)** - `steel-sp1-host`'s `RecordingTransport` answers queries with an
   in-process `EthOracle` (the same `handle_query` the other backends use) and records every
   encoded `OracleResponse` in query order. Run the app's code once natively against it.
2. **stdin** - write `count: u32` then `count` x `write_vec(response)` into `SP1Stdin`, then the
   app's own input.
3. **guest** - `steel-sp1-core::read_prefetched()` reads the list; `Sp1PrefetchedTransport` hands
   the responses out in order, one per `roundtrip`. The guest validates every proof as on the other
   backends (the transport is a fetch channel, never a trust boundary).

Guest binaries mirror risc0's (`callproof`, `blobgit`, `conformance`); the journal commit is
`sp1_zkvm::io::commit_slice(&journal)` -> SP1 public values.
