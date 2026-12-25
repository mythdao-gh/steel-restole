# Plan: `steel-restole` — zkVM-generic Steel (Ethereum commitment validation)

Port [Steel](https://boundless-xyz.github.io/steel/risc0_steel/ethereum/) so that the
**exact same Ethereum commitment validation layer** runs on risc0, Ziren, and
Airbender, with a thin, documented seam where new hash-based zkVMs plug in.

## Source of truth (upstream is down)

- `github.com/boundless-xyz/steel` currently 404s; crates.io `risc0-steel` ≥ 0.11.2
  is a tombstone (`compile_error!`). The last real crates.io release (0.11.1) is
  ancient (alloy 0.7 / revm 9).
- **Use the local full clone: `~/Code/3rdparty/steel`** (HEAD `f6fc629`, past
  `v3.0.0` `4cc2736`; includes Fusaka support, EIP-2935 history commits, alloy 2.x /
  revm 38). A `git fast-export` backup sits next to it
  (`steel.git-fast-export-488c0ea590fc0e57.gz`). Vendor from this clone; do not rely
  on the network for upstream.

## Key finding that shapes the whole port

**Steel v3 core has zero real zkVM dependencies.** `crates/steel/src` (account,
beacon, block, config, contract, ethereum, event, history, merkle, mpt, precompiles,
state, sync, verifier) is pure alloy + revm + serde; the only `risc0` strings are
doc-comment crate names. Coupling to a zkVM exists at exactly **three seams**, all in
example guest code, not in the library:

1. **Input seam** — guest reads the proof-carrying input (upstream `EthEvmInput`).
   Serialization here is **backend-pluggable, defaulting to CBOR** for production VM
   wire format (canonical, self-describing, `no_std`-friendly via `ciborium`); each
   backend may *additionally* expose its native API (risc0 `env::read`, Ziren
   `zkm_zkvm::io::read`) as an opt-in. **Postcard is used in tests/conformance
   fixtures** (compact, `no_std`, schema-less serde) so cross-backend fixtures stay
   small and comparable without dragging CBOR tooling into the test harness.
2. **Journal seam** — guest commits `env::commit_slice(&commitment.abi_encode())`
   (96 bytes: `(uint256 id, bytes32 digest, bytes32 configID)`). Journal bytes stay
   ABI-encoded regardless of input serialization — that format is the on-chain
   contract with `Steel.sol` and never changes.
3. **Hash acceleration seam** — keccak256 dominates (MPT proofs, header/tx/receipt
   hashing); sha256 needed for beacon SSZ (`tree_hash`). Each target zkVM accelerates
   these differently, but all via patched RustCrypto crates or a syscall/delegation.
4. **State/RPC seam (new in this port, per user direction)** — the guest pulls chain
   state *through the zkVM* instead of receiving host-prefetched `EthEvmInput`:
   - Guest keeps running revm against a `RevmDatabase` that **records every state
     access** (account, storage slot, bytecode, blockhash, log filter) and, at the
     end of the program, emits the recorded access set via the output seam.
   - A **backend host extension** (risc0: executor `Syscall` impl / coprocessor hook;
     Ziren: host `ZKMStdin` extension or syscall extension; Airbender: CSR
     non-determinism oracle handler) receives the access set, performs the RPC
     (`eth_getProof` batches, `eth_getCode`, ancestor blocks, `eth_getLogs`),
     computes the same proof set Steel's `ProofDb` computes today, and feeds it
     back as VM input — after which the guest validates and executes against it.
   - Net effect: *no host preparation code* (no `Contract::preflight`, no
     `into_input`, no `env.commit` plumbing) — the host is just `execute()`/`prove()`
     over a guest that asks the VM for state. The backend host extension is shared
     and generic; per-app host code shrinks to nothing.
   - This is a strict superset of the upstream flow: the recorded-access-set +
     single-provider-round-trip is exactly what the merged multi-preflight produces,
     so proof-set size/efficiency is unchanged.

Keep the **journal byte format identical** so the existing Solidity verifier
(`contracts/src/Steel.sol`, `SteelVerifier`) works unchanged for every backend; only
the zkVM receipt verification differs.

## Target layout

```text
steel-restole/
├── crates/
│   ├── steel-core/        # vendored steel v3 core, zkVM-agnostic, renamed
│   │                      # (host feature keeps RPC preflight, shared by all backends)
│   ├── steel-op/          # (later) vendored op-steel
│   └── steel-guest/       # GuestIo abstraction + input decode + journal encode helpers
├── backends/
│   ├── risc0/             # steel-risc0: env::read / commit_slice glue + patch template
│   ├── ziren/             # steel-ziren: zkm_zkvm::io glue + ziren-patches template
│   └── airbender/         # steel-airbender: CSR/oracle IO glue + delegation helpers
├── contracts/             # Steel.sol verifier, unchanged from upstream
├── conformance/           # cross-zkVM fixture tests (see Phase 5)
└── PORTING.md             # the backend interface doc ("how to plug in a new zkVM")
```

`steel-guest` is intentionally tiny — the porting surface:

- `fn read_input<T: DeserializeOwned>() -> T` — decodes the input blob; default
  decoder is CBOR (`ciborium`), with the backend's native serde API as an opt-in
  override. The serialized *shape* of `EthEvmInput` is part of `steel-core` (serde
  impls), only the wire codec varies per backend.
- `fn commit_journal(&[u8])` (raw bytes → public values/journal)
- `fn state_syscall(access_set) -> proof_input` — backend host extension that turns a
  guest-recorded state-access set into validated EIP-1186 proofs (see seam 4)
- documented hash-acceleration requirements (patched `sha3`/`tiny-keccak`, `sha2`)
- host-side: no per-app preparation; the backend supplies the state-syscall handler
  wired to a provider, so the host is just guest ELF + `prove()`

PORTING.md is the deliverable that makes "newer zkVMs plug right in" true: it
specifies the three seams above as the complete backend contract.

## Phases

> **Status: all phases implemented.** 0 (vendor) · 1 (risc0) · 2 (no_std) · 3 (Ziren) ·
> 4 (Airbender) · 5 (conformance) · 6 (docs) are committed; see `README.md` for the current
> backend status matrix and `PORTING.md` for the backend contract. Deltas from this plan as
> written: the separate `crates/steel-guest` crate was folded into `steel-core`'s
> `src/oracle.rs`; backends are `backends/<vm>/{core,host,methods}`; the wire codec default
> is CBOR with postcard for fixtures (see the note in Phase 1/4).

### Phase 0 — Vendor & rename
- Copy `crates/steel` (+ `contracts/`, license) from `~/Code/3rdparty/steel` at a
  pinned commit into `crates/steel-core`; record upstream SHA in `VENDORED.md`.
- Rename crate; keep module structure/API identical. Workspace setup, toolchain pins.
- `cargo check --all-features` on host.

### Phase 1 — risc0 backend (reference implementation)
- Guest: binary crate per `~/.agents/docs/risc0-rust-setup.md`
  (`risc0-zkvm 3.0.6`, `default-features = false, features = ["std"]`,
  `risc0_build::embed_methods()`, getrandom custom cfg, guest logic in lib crates).
- Glue: guest records state accesses in a `RevmDatabase` wrapper, emits the access
  set, and the risc0 executor-side `Syscall` handler (added in `steel-risc0`)
  performs the RPC + proof computation and returns the bytes the guest then
  validates into an `EvmEnv` → `commit_slice`.
- Patches: `sha2`/`sha3` from `risc0/RustCrypto-hashes` (keccak precompile, risc0
  ≥1.2.1). Ensure `alloy-primitives` resolves its keccak through the patched crate
  (keccak-asm only activates on x86_64/aarch64, so riscv32 guests fall back
  automatically — verify in the lockfile).
- Iterate with `default_executor()`; real receipt via ExternalProver/`r0vm` (no full
  Xcode on this machine — CLT lacks `metal`; r0vm CPU path works, ~8s small proofs).

### Phase 2 — Extract `steel-guest`, no_std audit
- Factor Phase-1 guest code so risc0 specifics live only in `backends/risc0`.
- Make `steel-core` `no_std` + `alloc`: feature-gate `std` (host-only), alloy `std`
  features off for guest, revm `default-features = false` (already; c-kzg already
  dropped upstream), collections from `alloc`, check `thiserror`/`once_cell` no_std
  paths. Ziren guests are `#![no_std]` per ZKM docs; Airbender is no_std-only.
- Verify steel-core typechecks for `riscv32im` and `mipsel` targets with no zkVM dep.

### Phase 3 — Ziren backend
- Glue: `zkm_zkvm::entrypoint!`, `zkm_zkvm::io::{read, commit_slice}` (bincode stream,
  same as risc0 semantically) + a host-side state-syscall extension (stdin/oracle
  handler) that serves the guest-recorded access set via RPC.
- Patches: ziren-patches `sha3` (keccak_sponge syscall) + `sha2` (sha256_extend);
  confirm patched versions match resolved versions in Cargo.lock (Ziren warns on
  unused patches).
- Host: `ZKMStdin` + the `steel-ziren` syscall extension; no per-app preflight code.
- Note: a `ziren-5fe8aba22f6693c7` cargo git db exists on this machine (empty refs) —
  prior Ziren exposure; pin the current Ziren release (ZKM rebrand) explicitly.

### Phase 4 — Airbender backend (spike first)
- Spike: minimal Rust guest on zksync-airbender (`docs/writing_programs.md`):
  no_std, input via the non-determinism oracle / CSR reads, output to the designated
  memory region/registers. Confirm the guest-program → proof flow end to end. The
  CSR oracle handler *is* the natural home for the state syscall: the guest records
  accesses and the host oracle serves the RPC-derived proof bytes, so Airbender fits
  the same no-host-prep model.
- Hashes: delegation circuits via CSR `0x7c0` — BLAKE2s native; **verify keccak
  delegation availability/cost** in zksync-airbender (zksync-os uses one for the EVM
  keccak precompile). Fallback: pure-Rust keccak for v1 (slow but correct), upgrade
  to delegation later. sha256 delegation for beacon SSZ — same check.
- Journal: ABI-encoded commitment bytes into public outputs; document the mapping.

### Phase 5 — Conformance harness
- Host generates one fixture (pinned Sepolia/mainnet block, several storage/log
  reads + a historical EIP-2935 commitment + a beacon-root commitment), serializes
  the input with **postcard** (`postcard::to_allocvec`/`from_bytes`) — the standard
  test-harness codec.
- Each backend's guest consumes the identical postcard bytes (backends decode with
  their configured codec; conformance forces postcard so fixtures are
  cross-comparable); assert **identical 96-byte journals** on all backends, and
  identical revm call results.
- A separate production-mode check runs one backend end-to-end with the CBOR default
  to prove codec swap-ability.
- risc0 runs natively (executor). Ziren/Airbender toolchains: prefer Colima
  containers for Linux tooling per AGENTS.md (fail-closed if a required emulated
  feature is missing; no host-substitution claims).
- Solidity-side: run existing Steel.sol Foundry tests against a recorded journal.

### Phase 6 — Docs
- `PORTING.md`: the three-seam backend contract + checklist (IO, journal, keccak,
  sha256, target triple, patch table), with risc0/Ziren/Airbender as worked examples.
- README: status matrix per backend (blockhash / EIP-2935 / beacon commitments).

## Risks / open questions

- **Airbender guest ergonomics** are the least turnkey (CSR/oracle IO vs. serde
  streams); Phase 4 spike de-risks before committing to the full backend.
- **keccak delegation on Airbender**: must confirm against zksync-airbender source;
  cost model unknown until measured.
- **Input serialization**: default production codec is **CBOR** (self-describing,
  canonical); **postcard** for tests/conformance fixtures; native VM serde APIs
  available as opt-in overrides. steel's existing bincode roundtrip tests for
  headers/EIP-2718 are extended to postcard + CBOR roundtrips covering the full
  input type including alloy-trie proof nodes — serde impls must be codec-agnostic
  (no `serialize_bytes` length-prefix assumptions that differ across codecs).
- **Beacon commitments** need sha256 fast paths everywhere; if a backend lacks one,
  ship blockhash/EIP-2935 commitments first, beacon later.
- **RPC reachability**: chain-state access now funnels through each backend's
  state-syscall host extension instead of a per-app preflight; it inherits the same
  provider requirements (archive data for historical blocks, `eth_getProof` support,
  beacon endpoint for beacon commitments), but the requirement lives once per
  backend, not once per app.
- **State syscall determinism/soundness**: the guest must *validate* every returned
  proof against the committed block root (MPT, receipts, ancestor hash chain) exactly
  as today — the syscall is a convenience for fetching, never a trust boundary.
  Verify risc0's `Syscall` mechanism can pause/re-enter guest execution cleanly
  (it can: syscalls are the standard executor↔guest channel); Ziren/Airbender need
  equivalent two-phase guest runs (record accesses → re-run with served input).
- **op-steel** (`steel-op`) is a follow-up; same seams, op-revm chain specs.

## Versioning announcements

- All new crates (`steel-core`, `steel-guest`, `steel-risc0`, `steel-ziren`,
  `steel-airbender`) start at **0.0.1** per global policy — none are published under
  these names.
- The vendored core is a fork of unpublished-on-crates.io upstream (steel v3.0.0+,
  git-only); renaming + 0.0.1 avoids any impression of superseding upstream releases.
- Solidity contracts are vendored unmodified; no protocol version change — the
  journal/commitment ABI is byte-identical to upstream Steel v3.
