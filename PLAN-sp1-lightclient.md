# Plan: SP1 backend + light-client chaining inside the proof

Two additions:

1. **A fourth backend: SP1.** Same four seams as risc0/Ziren/Airbender (oracle transport, host
   harness, journal commit, guest program), so every Steel app (`callproof`, `blobgit`, …) runs
   under SP1 unchanged.
2. **Light-client chaining *inside* the proof** — for Taxis (`tacit.finance/taxis`, whose gates run
   in SP1 with helios) and research: a guest that proves an **Ethereum light-client update**
   (beacon chain sync committee) in the same proof as a Steel state read, on **every** proof
   system (risc0, Ziren, Airbender, SP1), so the commitment does not depend on an on-chain beacon
   roots contract and reaches *historical* state (the Taxis use: pinned finalized checkpoint →
   walk forward → prove a header's state root → read an account).

---

## 1. SP1 backend

### The seams (from `PORTING.md`)

| seam | SP1 |
| --- | --- |
| guest IO | `sp1_zkvm::io::{read, read_vec, commit, commit_slice, write}` |
| guest target | `riscv32im-succinct-zkvm-elf` |
| host io | `sp1_sdk` `ProverClient` / `SP1Stdin` writes |
| journal commit | `commit_slice(&journal)` → SP1 public values |

### The oracle transport

SP1 has **no syscall callback**: the host pre-fills `SP1Stdin` before the program runs
(`read_vec` reads the next input), and the guest can write to a hint stream it cannot read back.
So the guest cannot round-trip *during* execution the way risc0's `send_recv_slice` does.

The transport therefore uses SP1's **unconstrained pre-compile** pattern:

1. the guest, from inside the oracle roundtrip, needs a response to a query;
2. it cannot ask the host synchronously — so the transport **asks the host for the whole
   transcript up front**: the host runs the app's oracle session natively (recording the same
   `OracleQuery`s) and puts the sequence of `OracleResponse`s into `SP1Stdin` before execution;
3. the guest consumes responses in order, one per `roundtrip`.

This is exactly the shape of the existing `host::EthOracle` (the recording pass produces the
queries; `handle_query` produces each response). A `Sp1OracleTransport` holds a `Vec<Vec<u8>>`
of pre-serialised responses and pops one per `roundtrip`, failing loudly on under-run. The host
side (`steel-sp1-host`) is a `Preflight` pass: run the app natively with a recording
`EthOracle` to collect the query transcript, then write the responses into `SP1Stdin`.

The soundness property is unchanged: the guest *validates* every response (MPT proofs against
the block's state root, receipts, ancestor headers) — the transport is a fetch channel, never a
trust boundary (`PORTING.md` §1, "state syscall determinism").

### Deliverables

| path | what |
| --- | --- |
| `backends/sp1/core/` | `Sp1OracleTransport` (pre-fetched response queue), `init(chain_spec, block)`, `commit_journal` |
| `backends/sp1/host/` | `EthOracleSp1` (preflight: run the app to collect the transcript, build `SP1Stdin`) |
| `backends/sp1/methods/` | `build.rs` (sp1-build ELF), `Cargo.toml`, guest bins (`conformance`, `blobgit`, `callproof`) |
| `backends/sp1/methods/tests/` | e2e: the shared conformance/blobgit/callproof vectors under SP1 (executor only; proving is a separate opt-in) |
| `PORTING.md` | SP1 row in the seam table, the pre-fetched-transcript note (the reason SP1 is not a syscall channel) |

---

## 2. Light-client chaining inside the proof

### What Taxis needs

A Taxis gate proves "account X has at least Y ETH on Ethereum" (`tacit.finance/taxis`):
- the program starts from a **pinned finalized checkpoint** (beacon block root at slot `s0`);
- it **walks sync committees forward** (verifies 2/3 committee signatures on each update) to a
  header whose **state root** it trusts;
- it reads the account's balance against that state root (a Merkle proof);
- it commits the statement; SP1 + Groth16 wraps the proof.

Steel today proves a *state read* against a commitment that the **on-chain verifier** validates
against `BLOCKHASH` (≤ 256 blocks) or the EIP-4788 beacon-roots contract (≤ 8191 blocks) — so
it cannot reach a **pinned checkpoint from days ago** and it cannot *chain* a beacon update.

The gap is the **light-client link**: from a trusted anchor (a finalized checkpoint the verifier
pins) to a block whose state root Steel can verify. `steel-core` already has most of the pieces
for the *static* part (`beacon::BeaconCommit` — an execution block hash included in a beacon
block — and `history::HistoryCommit` — walking beacon-roots-contract state forward), but not
for the *chained* update (sync-committee signatures).

### The design: `steel-core::lightclient`

Add a **pure, `no_std`, zkVM-agnostic** light-client module to `steel-core`:

```rust
/// A beacon light-client update: proves the transition from `old_root` to `new_root` across
/// one sync-committee period (or several).
pub struct LightClientUpdate {
    /// The attested (new) beacon header root.
    pub new_root: B256,
    /// The store's current finalized root and epoch (the anchor).
    pub finalized_root: B256,
    pub finalized_epoch: u64,
    /// The sync committee (pubkeys + aggregate) that signed.
    pub sync_committee: Vec<[u8; 48]>,     // BLS12-381 compressed G1
    pub sync_committee_bits: Bitfield,      // participation bits
    pub signature: Vec<u8>,                 // BLS12-381 aggregate G2 (96 bytes)
    /// The header being attested (SSZ container its computed root is the message).
    pub header: BeaconHeader,
    /// Optional fork-version context (BELLATRIX/CAPELLA/DENEB/ELECTRA).
    pub fork_version: [u8; 4],
}
```

`verify_update(update, chain_spec)` performs, in the guest:

1. recompute the **signing root** from `header` + `fork_version` (and the fork's
   `domain_type`);
2. check the **sync committee** has 512 pubkeys and that the aggregate signature is a valid
   BLS12-381 aggregate over the participating pubkeys' `signing_root` (≥ 2/3 participation);
3. compute `new_root = hash_tree_root(header)` and check it consistent;
4. return the new verified root (and its **state root**), so Steel can then verify a state read
   against that state root with **no on-chain beacon-root oracle** — the proof itself is the
   light client.

Then a **chained commitment**:

```rust
pub struct LightClientCommit {
    /// The anchor (pinned) beacon root: what the verifier supplies.
    anchor_root: B256,
    anchor_slot: u64,
    /// The chain of updates from anchor to the target header.
    updates: Vec<LightClientUpdate>,
    /// The target execution block's commitment (the Steel commitment, validated by this proof).
    header_commit: Commitment,
}
```

`BlockHeaderCommit` for `LightClientCommit` re-proves the target execution header's commitment
by walking the updates: it starts from `anchor_root`, verifies each update, and checks that the
target header's beacon root is the last verified root. It returns a commitment whose **version is
`CommitmentVersion::LightClient` (new, value 3)** — meaning "this block is attested by a light
client the verifier pinned, not by BLOCKHASH/EIP-4788".

On-chain side: `Steel.sol` gains `validateLightClientCommitment(commitment, anchorRoot)`:
- the commitment's `digest` is the target **beacon block root**;
- the verifier compares it with the light-client **anchored** root chain (the anchor is a
  storage value on the consumer, e.g. a Taxis lock's pinned checkpoint), and rejects anything
  not anchored (fail closed if no anchor is configured).
- **Anyone** can push a verified update to advance the anchor (a permissionless
  `LightClient` registry contract in `contracts/src/`), or the consumer pins one root and the
  proof carries the chain from it.

### Every proof system

The light-client module is **pure `steel-core`** (no zkVM deps, `no_std` + alloc), so it runs
in **all four backends** (risc0, Ziren, Airbender, SP1) and in any future one. BLS12-381
verification uses the workspace's `ark-bls12-381` (already in the lockfile through revm's
arkworks fallback), with an optional `blst` fast path behind a feature for hosts.

### Deliverables

| path | what |
| --- | --- |
| `crates/steel-core/src/lightclient/` | `LightClientUpdate`, `verify_update`, `LightClientCommit: BlockHeaderCommit`, SSZ hashing of beacon headers, BLS12-381 aggregate verify |
| `crates/steel-core/src/lib.rs` | `CommitmentVersion::LightClient = 3` |
| `contracts/src/LightClient.sol` | `validateLightClientCommitment` in `Steel.sol` + a permissionless `LightClientAnchor` registry (anchor root per chain, updated by verified updates) |
| `contracts/test/LightClient.t.sol` | Foundry: anchor pinned, anchored root accepted, unanchored rejected, chain walk |
| `backends/*/methods/tests/` | a shared light-client vector run under risc0 (and SP1 executor) |
| `conformance/src/lightclient.rs` | the pinned update vector (a real mainnet update, checkpoint → header, cross-checked) |

### Notes

- The **anchor** is the trust root: the verifier must supply it (pinned in storage, or the
  `LightClientAnchor` registry). Steel's existing commitment validation is untouched.
- The synced **state root** then feeds the existing Steel state-read machinery (`StateDb`,
  `Contract`), so all of `steel-callproof` (templates, blobs, gzip) works against light-client
  state too.
- Scope of this round: the module + tests + SP1 backend; the Taxis gate itself is a downstream
  consumer.
