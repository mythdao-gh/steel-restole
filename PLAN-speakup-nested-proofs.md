# Plan: PSE SpeakUp (research) + nested proof chaining (verify a Steel commitment inside a proof)

Two related additions — **nested commitments implemented** (steps 1, 3 adapters, 4 are landed), the
**SpeakUp spike** (`crates/steel-speakup-verify`) and the **cross-verifier tooling**
(`crates/steel-core/src/journal.rs` + `contracts/src/ReceiptValidators.sol`) are landed too; see §4
status and `backends/speakup/README.md`:

1. **Nested proof chaining**: a zkVM guest verifies a Steel commitment *inside* the proof, so one
   outer proof carries "this block's state was read, and here is the proof that the block is
   canonical". The motivating instance is **a SpeakUp proof verified inside a Ziren VM**: the
   SpeakUp *verifier* is run inside a zkVM, its designated-verifier secret (`Δ`, plus the VOLE
   transcript) is a private witness, and the zkVM's own verifier only checks the zkVM proof —
   turning an interactive, designated-verifier SpeakUp acceptance into a publicly verifiable
   statement (§2.4).
2. **PSE SpeakUp research**: what SpeakUp is, what a SpeakUp "proof" actually is (interactive,
   VOLE-based, designated-verifier, linearly verified), and what it means for steel-restole — both
   as a research target and as a potential fifth backend (wasm32 guest, verifier is a party, not
   a contract).

This rounds out the existing four backends (risc0, Ziren, Airbender, SP1) and the light-client
chaining (`PLAN-sp1-lightclient.md`). Read that plan first: the light client already shows the
shape of "verify something about Ethereum inside the proof".

---

## 1. What SpeakUp is (research notes, 2026-12-28)

Sources: `privacy-ethereum/speakup` (docs `introduction.md`, `proof-system.md`,
`architecture/*.md`; a design draft, the repo is a documentation + browser demo site, archived
2026-08-19), `privacy-ethereum/mpz` (the library the demo runs on), and the browser demo
`privacy-ethereum/speakup/demo` (`speakup-wasm` + `guests/`).

### 1.1 The model

- A **zkVM over WebAssembly** (the ISA is wasm; guests are Rust/C compiled to `wasm32`).
- **VOLE-based proof system** (Wolverine / Mac'n'Cheese / QuickSilver lineage): sVOLE
  correlations, a homomorphic commitment scheme `M[x] = x·Δ + K[x]`, linear ops free, AND gates
  cost one sVOLE each, QuickSilver check for products, offline memory checking (Spice/Yang-Heath)
  for RAM.
- **Interactive and designated-verifier by construction.** The prover and verifier are two parties
  that *communicate* (streaming). The verifier holds the secret `Δ`. There is no NIZK, no Fiat-
  Shamir transform, no succinct proof object, no on-chain verifier: the verification state is held
  by the verifier party.
- **Consequences** (from the docs' own framing): fast prover (linear in program size, mobile/browser
  capable), large proof / linear-time verifier, post-quantum (only symmetric primitives for the OT
  stack: Chou-Orlandi base OT, KOS, Ferret), and privacy-first (the prover learns nothing about the
  verifier's `Δ`; the verifier learns only what the guest `reveal`s).
- **What is revealed**: the guest program explicitly `reveal`s values (VCI — verifiable compute
  interface). The verifier learns exactly the revealed bytes and nothing else. In `mpz` terms the
  verifier holds `Key`s and the `Delta`, the prover holds `Mac`s; `reveal` sets a value public.
- **Guests**: `mpz-vm-sys` (a guest syscall library: `reveal`, `sha256_compress`, …); memory is
  handed in through wasm-bindgen/Component-Model `cabi_realloc`, the host stages public/private
  memory at a pointer.
- **Two execution modes** (from the design doc): *public trace* (control flow resolved from public
  data — straight-line specialized circuits, very cheap; i32 ops ~32 sVOLE) and *private trace*
  (control flow depends on private data — a uniform CPU emulator, ~700 sVOLE per step). Mode
  switches on the fly. This is the same "public vs private path" split a Steel read would hit:
  hashing a block header is public-trace work; a private branch (e.g. "which storage slot this
  key maps to") is private-trace.

### 1.2 Why this matters for Steel

Steel's job is **Ethereum state reads with a commitment** (a block header's state root + an MPT
proof + revm execution). SpeakUp's job is **client-side, privacy-preserving proving about private
data**. They meet in two ways, and both are interesting:

**A. SpeakUp as a *consumer* of Steel (privacy-first Steel reads).**
A SpeakUp guest could hold private data (a credential, an account, a TLS transcript) and prove
"this private datum satisfies a predicate against Ethereum state at block B" — without revealing
the datum or which account it is. The natural shape:

```text
private:  account key/address, the MPT proof path, any predicate witness
public:   block header (or its commitments), the predicate statement, revealed verdict
program:  verify the Steel commitment for block B (header hash + state root),
          verify the MPT proof for the private account against that state root,
          evaluate the predicate over the private data,
          reveal(verdict), reveal(commitment/journal digest)
```

SpeakUp's cost model fits this unusually well: the **public** parts of the work (the block header
hash, the MPT path verification when the path is public, the commitment ABI encoding) are
public-trace and cheap; the **private** parts (the witness-dependent branch, private account
addresses) pay private-trace cost, which is the price of privacy and the point of SpeakUp.

**B. Steel as a *verifier* of SpeakUp (chaining).**
The other direction: a Steel proof whose statement includes "a SpeakUp proof verified". This is
the harder direction because SpeakUp is **interactive and designated-verifier**, so "verifying a
SpeakUp proof inside a Ziren/risc0 guest" is not "check a seal" — it is "re-run the *verifier
party's* half of the VOLE protocol inside another zkVM". The design that makes that sound and
useful is in §2.4: **run the SpeakUp verifier inside the zkVM, with its designated-verifier
secret hidden as a private witness**; the zkVM verifier then just checks the zkVM proof, and the
statement becomes publicly verifiable without ever revealing the secret.

### 1.3 What a "SpeakUp proof" is, concretely, for integration purposes

| aspect | SpeakUp | consequence for us |
| --- | --- | --- |
| proof object | none (a transcript; verification state is the verifier's `Delta` + `Key`s) | there is no "seal" to put in a journal; a chain carries the *transcript* and re-runs the verifier (§2.4) |
| verifier | an online party holding `Delta` | **run the verifier inside a zkVM with `Delta` as a private witness**; the zkVM proof is the publicly verifiable object (§2.4) |
| soundness | statistical (VOLE MACs, `λ = 128`) | not post-quantum-problematic, but the *transcript* is large |
| public output | only what the guest `reveal`s | the revealed bytes are the "journal" |
| guest target | `wasm32-unknown-unknown` | Steel would need a `wasm32` build path (see §3.4) |
| library | `mpz` (`mpz-vm-zk` Prover/Verifier, `mpz-ot`, `mpz-circuits`) | would be a dependency, not a fork |

---

## 2. Nested proof chaining — the general design

"Run Steel commitment verification in the proof" means: **inside the outer zkVM guest**, verify
that the Ethereum block a Steel read used is canonical — either by verifying a *proof* of that
fact (an inner zkVM receipt, a light-client chain, an attestation) or by re-running the on-chain
check against data the outer proof carries.

Today steel-restole has three flavours of "the block is canonical":

| mechanism | where the check happens | trust assumption | module |
| --- | --- | --- | --- |
| `CommitmentVersion::Block` (0) | on-chain `BLOCKHASH` / EIP-2935 history contract | ≤ 256 / ≤ 8191 blocks old; chain consensus | `Steel.sol` `validateBlockCommitment` |
| `Beacon` (1) / `Consensus` (2) | on-chain EIP-4788 beacon-roots contract | ≤ 8191 blocks old | `Steel.sol` `validateBeaconCommitment` |
| `LightClient` (3) | **in-proof** (sync-committee chain from a pinned anchor) | anchor pinned by the verifier | `steel-core::lightclient` + `contracts/src/LightClient.sol` |

What is missing is the fourth: **nested commitments** — the outer guest verifying an inner
commitment *inside Steel itself*, using `SteelVerifier::new(&env).verify(&inner)` against the
outer env's own EIP-2935 history contract / EIP-4788 beacon-roots contract (§2.3). That is the
same code path the chain runs, so the nested check needs no new verifier and no new Solidity.
The proof-level arm (verifying an inner *proof* — a risc0 receipt, a Ziren deferred proof, an SP1
proof, a SpeakUp verifier run — §2.1/§2.2) composes with it: verify the inner proof, then
Steel-verify the commitment it carries.

So: **nested commitments use Steel to run the commitment verifier within Steel itself** (§2.3),
and the generic proof-level seam (§2.1) is what brings an outer statement in from another VM.

### 2.1 The seam

Everything about "verify an inner proof" reduces to one trait. Put it in `steel-core` (pure
`no_std`, no zkVM deps), next to `BlockHeaderCommit`:

```rust
/// A verified inner statement: what the inner proof committed to, and the commitment it attests.
pub struct InnerProofStatement {
    /// The program/image the inner proof is for (risc0 image id, Ziren programVKey, SP1 vkey, …).
    pub program_id: B256,
    /// The 32-byte digest of the inner journal / public values.
    pub statement_digest: B256,
    /// The Steel commitment the inner proof attests (decoded from its journal).
    pub commitment: Commitment,
}

/// Verify an inner proof inside the guest.
pub trait InnerProofVerifier {
    /// The backend's proof bytes (a risc0 receipt, a Ziren deferred-proof handle, …).
    type Proof;
    /// Verify `proof` attests `program_id` with `statement_digest`; return the statement.
    fn verify(&self, program_id: B256, proof: &Self::Proof) -> Result<InnerProofStatement, InnerProofError>;
}
```

Two things make this trait the right seam rather than a per-backend hack:

1. **The journal's *meaning* is already backend-neutral.** `Commitment` (96 bytes) and its
   `abi_encode()` are shared (`crates/steel-core/src/lib.rs`); only the *digest* the VM commits
   differs (risc0 `sha256(journal)`, Airbender `keccak256(journal)` as 8 words — see
   `PORTING.md` "When the VM's public output is too small"). The trait takes the digest as an input
   and lets the backend compute it.
2. **Each backend already has an in-guest proof-verification syscall** (or an equivalent), so the
   implementation is thin (see §2.2).

### 2.2 What each backend gives the guest

| backend | in-guest inner-proof check | notes |
| --- | --- | --- |
| risc0 | `risc0_zkvm::guest::env::verify(image_id, journal)` (`sys_verify_integrity`) | **native** composition: registers an *assumption*; the outer receipt proves the inner claim. `verify_integrity` for a receipt-aware path. No seal needed in the guest — the assumption digest is the binding. |
| Ziren | `zkm_zkvm::lib::verify::verify_zkm_proof(vk_words, pv_digest)` (deferred proofs) | **native**: folds `(vkhash, pv_digest)` into `DEFERRED_PROOFS_DIGEST`; the recursion layer checks each carried proof. Already used by `eth/utils/attest/rust/attest-ziren-guest` (two inner proofs, batch digest, 409k instructions). |
| SP1 | `sp1_zkvm::syscalls::syscall_verify_sp1_proof(vk_digest, pv_digest)` (`VERIFY_SP1_PROOF` ecall) | **native**: updates `DEFERRED_PROOFS_DIGEST` with `p2_hash(prev ‖ vk ‖ pv)`; the recursion layer checks it. Same shape as Ziren. |
| Airbender | needs checking | Airbender has proof recursion in its SDK; whether the *guest* has a verify syscall (or the host injects the inner proof verification as a query) is an open question — see OQ-3. |
| SpeakUp | **no guest syscall** — the verifier is a *party* | See §2.4: run the SpeakUp verifier *inside* a zkVM with `Δ` and the VOLE transcript as **private witness**, so the prover is the only entity that knows the designated-verifier secret and the zkVM's verifier just checks the zkVM proof. Not a syscall; a verifier-in-witness guest. |

So for the three publicly-verifiable backends, nested chaining is **mostly already in the VM** and
the work is a thin adapter + the composition semantics. That is the good news: the "verify a Steel
commitment in the proof" is not a new cryptographic construction, it is:

```text
outer Steel guest:
  for each inner (program_id, journal, proof):
      inner_verifier.verify(program_id, proof)        // proof-level arm (syscall, §2.2)
      let c = Commitment::from_journal(journal)       // decode, shared
      SteelVerifier::new(&env).verify(&c)             // ← nested commitment check (§2.3)
  ...apply the outer Steel state reads, commit the outer journal (+ inner statement tail)...
```

### 2.3 The nested-commitment design — Steel verifies the commitment inside Steel

The nesting is **not a new verifier**: Steel already ships the in-guest commitment verifier.
`SteelVerifier::new(&env).verify(&commitment)` (`crates/steel-core/src/verifier.rs`) checks a
commitment *from inside a Steel guest*, against the outer env's own state:

- `CommitmentVersion::Block` (0) → the outer env's **EIP-2935 history storage contract**
  (`HistoryStorageContract`) when the spec has EIP-2935, else `BLOCKHASH` within 256 blocks;
- `Beacon` (1) → the outer env's **EIP-4788 beacon-roots contract** (`BeaconRootsContract`);
- `LightClient` (3) → nothing to check against chain state (the chain was verified in-proof);
- always: `commitment.configID == config_id`.

So "run the commitment verifier within Steel itself" is:

```text
outer Steel guest (any backend: risc0 / Ziren / Airbender / SP1)
  env   = outer EthEvmInput.into_env(&chain_spec)     // the outer block, its state, its history
  inner = Commitment::from_journal(inner_journal)      // the inner Steel proof's 96-byte journal
  SteelVerifier::new(&env).verify(&inner)              // ← the nested verification, in-guest
  // ... outer reads against env, commit the outer journal ...
```

Why this is the right primitive (and why it needs no new crypto):

1. **It is the same code path as on-chain validation.** `SteelVerifier` is the guest mirror of
   `Steel.sol`'s `validateCommitment`: the EIP-2935 history contract and the EIP-4788 beacon-roots
   contract are *real contracts in the outer env's state*, reached through the same `Contract`
   machinery every Steel read uses. A nested commitment validated in-guest is therefore validated
   by exactly the rules the chain would apply — the outer proof just proves that check.
2. **It is bounded by the outer env's history window.** The EIP-2935 ring buffer holds 8191
   block hashes and the EIP-4788 ring 8191 beacon roots, so a nested v0/v1 commitment can be
   checked *only* for blocks inside the outer env's window (relative to the outer block). That is
   a real constraint: "verify a commitment to an old block" is the light-client arm (§4 step 5),
   not this one. The nested arm is for **recent** blocks — the common case (an inner proof pinned
   to a block a few hundred blocks back, verified inside a fresh outer proof).
3. **The trust chain is the receipt, twice.** The outer receipt authenticates the outer journal;
   the outer journal's commitment is validated on-chain (v0/v1 as usual, or v3 via the light
   client). The inner statement is only visible to the outer proof, so a consumer that needs it
   reads it from the journal tail (see below). No new on-chain verifier is required for the
   nested check itself.

The pieces to add are therefore small:

```rust
/// The nested check, carried alongside the outer commitment so a consumer can see which inner
/// Steel commitment was verified. The verification itself is `SteelVerifier::verify` — this type
/// only records what was checked, for the journal tail.
pub struct SteelVerifiedCommit {
    /// The inner Steel proof's commitment (decoded from its journal; `Commitment::from_journal`
    /// is a new small helper: the 96-byte `abi_encode()` of a `Commitment`).
    pub inner: Commitment,
    /// The inner proof's program id (risc0 image id / Ziren programVKey / SP1 vkey) and journal
    /// digest, for the tail — so the consumer knows *which* inner proof was checked.
    pub inner_program_id: B256,
    pub inner_journal_digest: B256,
}

impl<H: EvmBlockHeader> BlockHeaderCommit<H> for SteelVerifiedCommit {
    fn commit(self, header: &Sealed<H>, config_id: B256) -> Commitment {
        // `SteelVerifier::new(&env).verify(&self.inner)` was run by the guest before committing;
        // this returns the ordinary outer commitment (the outer env's header), version 0.
        Commitment::new(CommitmentVersion::Block as u16, header.number(), header.seal(), config_id)
    }
}
```

Two shapes, both using the same `SteelVerifier`:

**(a) Steel verifies a Steel commitment (the nested check).**
The outer guest does its own read against `env` *and* verifies the inner Steel commitment with
`SteelVerifier::new(&env).verify(&inner)`. The outer journal is
`outer_commitment ‖ abi_encode_params((innerProgramId, innerJournalDigest))` — the 96-byte
commitment as always plus a tail carrying which inner proof was checked (the same tail convention
`CallProof` already uses; the receipt-authenticates-journal rule from `PORTING.md` applies).

**(b) Chained commitments as the *outer* statement (proof-level nesting, §2.2).**
When the inner proof is not a Steel commitment but an arbitrary inner proof (a risc0 receipt, a
Ziren deferred proof, an SP1 proof, a SpeakUp-verifier run), the outer guest verifies it with
`InnerProofVerifier` (§2.1) and *then* runs `SteelVerifier::new(&env).verify(&inner_commitment)`
on the commitment that proof attests. So the two arms compose: syscall-verify the inner proof,
then Steel-verify the commitment it carries.

**What this means for the on-chain side.** No new `CommitmentVersion` and no new `Steel.sol`
branch are needed for the nested check: the outer commitment stays version 0/1 (validated as
today), and the inner statement lives in the journal tail (readable by a consumer, authenticated
by the outer receipt). `CommitmentVersion::Chained = 4` is therefore **not** proposed; the
journal tail is enough, and it keeps `Steel.sol` untouched.

**What is *not* covered by this arm**: verifying a commitment to a block outside the outer env's
EIP-2935/EIP-4788 window (needs the light client, §4 step 5), and verifying a commitment whose
`configID` differs from the outer env's chain (the `SteelVerifier` config check rejects it —
correctly: a proof for another chain is a different statement).

### 2.4 The SpeakUp-in-Ziren instance — the zkVM-run verifier

**The idea (for any consumer of this pattern):** run the SpeakUp *verifier* inside a zkVM, with
the designated-verifier secret (`Δ`) and the VOLE transcript as **private witness**. The prover is
then the only entity that knows the designated-verifier secret, and the outer zkVM's verifier
**just checks the zkVM proof** — it never learns `Δ`. This turns SpeakUp's interactive,
designated-verifier acceptance into a **publicly verifiable** statement.

Why this is the right shape:

- **SpeakUp's soundness is a *verifier-side* computation.** `mpz-zk`'s verifier runs with `Δ`
  (held by the designated verifier) plus the prover's transcript and the guest's `reveal`s; if
  `Verifier::execute` + `check` (the QuickSilver check) passes, the revealed statement is sound.
  That computation is just code — so it can be proven, not run.
- **Hiding `Δ` in the zkVM is what removes the designated-verifier limitation.** The zkVM's
  witness holds `Δ` *in the clear* (a normal private witness: any real zkVM is zero-knowledge about
  its witness), and its public output is only the statement the SpeakUp guest `reveal`ed. The
  outer verifier — a chain contract, a Ziren verifier, an auditor — sees the zkVM proof, the
  program id, and the revealed statement; it never sees `Δ`, the transcript, or the private data.
- **It is a straight zkVM-verifies-zkVM nesting**, so it reuses §2's `InnerProofVerifier` seam:
  the inner "proof" is the SpeakUp transcript (one side of the VOLE protocol), and the "verifier"
  is the re-run of SpeakUp's verifier party. Concretely, the outer guest is a Ziren (or risc0/SP1)
  guest that:

  ```text
  Ziren (outer) guest — witness: Δ, transcript, private inputs
    input (public):  speakup program id, the statement to check, the expected revealed bytes
    run:  mpz-zk Verifier::new(Δ) over the transcript + revealed values
            -> VerifyError if any page/gate check or the QuickSilver check fails
    check: the revealed statement equals the expected statement
    commit: (speakup program id, statement digest, Steel commitment if any)
  ```

  The Ziren proof committed to the outer journal is then verified by the usual Ziren verifier on
  chain (or as an inner deferred proof in another zkVM). No new cryptographic construction: it is
  **a hidden-witness verifier run**.

- **What must stay private** (in the zkVM witness, never committed): `Δ`, the VOLE keys
  (`Key`s), the transcript, the SpeakUp guest's private inputs. **What is public**: the SpeakUp
  program id, the revealed statement digest, and the Steel commitment (if the SpeakUp program
  included one). This is the same private-witness discipline `steel-core`'s Steel proofs already
  have (the MPT proofs and header are public in Steel; here the whole transcript/secret is
  private).

- **Cost**: the SpeakUp verifier is *linear* in the circuit (VOLE verifier cost per sVOLE,
  QuickSilver check over all gates, memory-checking permutation products; docs: ~96 sVOLE per RAM
  access, ~1 sVOLE per AND gate). Running that inside Ziren is the expense; SpeakUp's own docs
  frame the trade as "prover light / verifier linear", and this design deliberately moves that
  linear verifier *inside* a proving system (the zkVM) so the on-chain verifier is O(1) — the
  classic "verify an interactive proof by proving the verifier script" pattern (cf. folding,
  verifier-in-circuit). Expect the zkVM's circuit size to be dominated by the QuickSilver check
  over the SpeakUp transcript; batching and masking, plus the deferred-proof mechanism, keep the *outer*
  proof small.

- **What this buys / when to use it**: a consumer who wants to accept a SpeakUp acceptance *on
  chain* or *in another proof* (e.g. a Steel proof that reads a registry updated by such an
  acceptance). It is **not** needed for the privacy use case itself (there the SpeakUp verifier is
  the party being convinced); it is for **portability** of the acceptance — the "so the prover is
  the only entity that knows the designated-verifier secret, and the zkVM verifier just checks the
  proof" property.

- **Caveat / open**: the one thing this does *not* fix is a SpeakUp verifier that keeps state
  across sessions or that the zkVM project cannot re-run from a transcript alone (e.g. the
  verifier's `Delta` must be a single fixed secret for the proof to be reproducible, and the
  transcript must be the complete message trace). The research note must list exactly what the
  `mpz-zk` verifier needs as input (from the `mpz-zk/src/verifier.rs` API: `delta`, per-call
  `input_keys`, `gate_keys`, the `check` SVOLE keys and `UV`). If any input is a verifier-local
  RNG value that is not in the transcript, the prover must carry it in the witness — which is
  fine for soundness but means the statement is "given the verifier's transcript-verifying run",
  not "the verifier's whole private state".

**SpeakUp-as-Steel-client (the other direction, unchanged from §1.2 A)** stays a separate, simpler
spike: a SpeakUp wasm guest that reads Steel state and reveals only a verdict (§3).

So the honest plan for the SpeakUp arm is:

- **Nested proofs (generic)**: the `InnerProofVerifier` seam + risc0/Ziren/SP1 adapters (§2).
- **SpeakUp verifier-in-zkVM**: document and prototype the §2.4 pattern — a Ziren (or risc0) guest
  that re-runs the `mpz-zk` verifier with `Δ` as a private witness and only commits `(program id,
  revealed statement, commitment)`. This is the "verify a SpeakUp proof in the Ziren VM" instance,
  and it is sound because the secret stays in the witness and the outer verifier checks the zkVM
  proof.
- **SpeakUp as a Steel client**: a wasm32 SpeakUp guest over the Steel verification path (§3).

### 2.5 Deliverables (nested proofs)

| path | what |
| --- | --- |
| `crates/steel-core/src/nested.rs` | `InnerProofStatement`, `InnerProofVerifier`, `InnerProofError` (proof-level arm), `SteelVerifiedCommit` (the in-guest Steel-verifies-Steel arm), journal tail encoding for the inner statement |
| `crates/steel-core/src/verifier.rs` | nothing new — `SteelVerifier::verify` is the nested verifier; add a doc note that it is the in-guest mirror of `Steel.sol`'s `validateCommitment` and is used for nested checks |
| `backends/risc0/core/` | `Risc0InnerVerifier`: `env::verify(image_id, journal)` (assumption) + receipt-integrity variant |
| `backends/ziren/core/` | `ZirenInnerVerifier`: `verify_zkm_proof(vk_words, pv_digest)` (deferred proofs) |
| `backends/sp1/core/` | `Sp1InnerVerifier`: `syscall_verify_sp1_proof(vk_digest, pv_digest)` |
| `crates/steel-core/src/nested/tests` | unit tests with a fake verifier (statement → commitment) |
| `backends/*/methods/tests/nested.rs` | e2e: an inner Steel guest proof verified in the outer guest, on each backend |
| `contracts/src/Steel.sol` | **no change** — the outer commitment stays version 0/1 (or 3 via the light client); the inner statement is a journal tail (receipt-authenticated, like `CallProof`) |
| `conformance/src/nested.rs` | a shared vector: inner Steel read + outer proof committing `(innerProgramId, innerStatementDigest)` |
| `crates/steel-speakup-verify/` (or `backends/speakup/verify/`) | the §2.4 pattern: a guest that re-runs the `mpz-zk` verifier over a SpeakUp transcript with `Δ`/keys as private witness and commits `(speakup program id, revealed statement digest, optional Steel commitment)` |
| `backends/ziren/methods/tests/speakup_verify.rs` | the motivating instance: Ziren outer guest runs the SpeakUp verifier in-witness; the Ziren receipt is the publicly verifiable object |

### 2.6 Risks / open questions (nested)

- **OQ-1 (inner-proof digest conventions).** Each VM commits a *different* digest of the same
  journal (risc0 `sha256`, Airbender `keccak256` words, SP1 `sha256` public values). The
  `InnerProofVerifier` must take the backend's convention and the outer guest must commit the
  *journal bytes* (or a canonical digest both sides agree on) so a consumer can check the chain.
  This is exactly the `PORTING.md` journal-binding rule applied twice.
- **OQ-2 (BLS12-381 hash-to-curve).** Light-client chaining (`lightclient::bls`) currently
  fails closed: `hash_to_g2` is a stub (§ `crates/steel-core/src/lightclient/mod.rs`), so no real
  sync-committee update verifies. Any "in-proof Ethereum canonicality" that relies on the light
  client needs the ETH2 `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` map implemented (or a
  vetted `blst` path). **Blocker for §2's light-client arm, not for the proof-syscall arm.**
- **OQ-3 (Airbender in-guest verify).** Confirm whether Airbender's guest has a proof-verify
  syscall / host query; if not, Airbender gets nested chaining via a host-injected query (the same
  prefetched shape as SP1's oracle) or is skipped for this wave.
- **OQ-4 (SpeakUp `wasm32` Steel).** `steel-core` builds for `wasm32-unknown-unknown`
  (`cargo check -p steel-core --target wasm32-unknown-unknown --no-default-features` passes
  today), but revm/alloy in a SpeakUp guest means a wasm-sized guest and a SpeakUp-specific
  `OracleTransport` over VCI (the reveal interface is not a roundtrip — it's a two-party staging
  of public/private memory). This is a research spike, not a delivery.

---

## 3. SpeakUp as a backend (research spike, optional)

If the research arm (§1.2 A) is pursued, the seams from `PORTING.md` map as:

| seam | SpeakUp |
| --- | --- |
| guest IO | wasm exports + `mpz-vm-sys` (`reveal`, `sha256_compress`, memory staged by the host) |
| guest target | `wasm32-unknown-unknown` (the demo pins a nightly and `mpz`'s forked AES) |
| host io | `mpz-vm-zk::{Prover, Verifier}` in a browser/worker or native, `mpz-ot` (Chou-Orlandi→KOS→Ferret) |
| journal commit | `reveal(&commitment.abi_encode())` (public) — the *verifier* learns the revealed bytes |
| proof | **none** — verification is the verifier party's runtime check (`Verifier::check`); to make a SpeakUp acceptance portable, re-run that verifier inside a zkVM with `Δ` as a private witness (§2.4) |

So a SpeakUp "backend" is not a journal-committing VM in the Steel sense: there is no receipt to
verify on-chain. The useful deliverable is a **SpeakUp guest crate** (`backends/speakup/guest`)
that demonstrates a private Steel read (a wasm32 build of the Steel verification path, with the
public/private memory split exposed to `mpz`), plus the VCI-based transport. It is research output,
not a production backend, and should not be advertised as one.

### 3.1 Deliverables (SpeakUp research)

| path | what |
| --- | --- |
| `backends/speakup/README.md` | the research note: the model, what composes (the §2.4 verifier-in-zkVM pattern; SpeakUp-as-Steel-client), and the wasm32 build recipe |
| `backends/speakup/guest/` | a SpeakUp guest crate over `mpz-vm-sys` that stages a block header + a private account witness, verifies the Steel commitment / MPT path, and reveals only the verdict + commitment |
| `crates/steel-core` | no change required for the guest, if the `wasm32` build stays green (§2.6 OQ-4) |

---

## 4. Order

**Status (2026-12-28): steps 1, 3 (adapters) and 4 are landed; the SpeakUp spike and the
cross-verifier tooling are landed as well (see the last two items).**

1. ✅ **Nested commitment (Steel-verifies-Steel)** — `crates/steel-core/src/nested.rs`
   (`InnerProofStatement`, `InnerProofVerifier`, `InnerProofError`, `NestedTail`,
   `nested_journal` / `decode_nested_journal`, `SteelVerifiedCommit`) +
   `Commitment::from_journal` (`crates/steel-core/src/lib.rs`) +
   `SteelVerifier::verify_journal` (`crates/steel-core/src/verifier.rs`). Unit tests in
   `nested.rs` (4) and anvil integration tests in `crates/steel-core/tests/nested.rs` (4): a real
   Prague anvil env where an inner commitment verifies inside the outer env, a wrong digest is
   rejected, a foreign configID is rejected, and the nested journal round-trips.
2. ⏳ **risc0 adapter** (`Risc0InnerVerifier`, `env::verify` assumption) — implemented in
   `backends/risc0/core`; needs a guest e2e (inner Steel read, outer guest verifies the inner
   receipt).
3. ✅ **Ziren + SP1 adapters** — `ZirenInnerVerifier` (`verify_zkm_proof`, `verify` feature on
   `zkm-zkvm`, plus `ziren_vk_words`) in `backends/ziren/core`, `Sp1InnerVerifier`
   (`syscall_verify_sp1_proof`, `verify` feature on `sp1-zkvm`) in `backends/sp1/core`. Guest
   e2e still to write (the attest repo's two-inner-proofs pattern is the template).
4. ✅ **Journal tail** — no `Steel.sol` change: the outer commitment stays version 0/1 (or 3) and
   the inner statement rides in `NestedTail` (OQ-5, settled).
5. **Light-client arm**: implement the ETH2 `hash_to_g2` (or plug in a vetted BLS12-381
   implementation) so `CommitmentVersion::LightClient` verifies real sync-committee updates; then a
   nested test can prove a *historical* block via the light client inside the proof.
6. ✅ **SpeakUp verifier-in-witness spike** — `crates/steel-speakup-verify` (`mpz` feature):
   `SpeakUpStatement` (64-byte journal head) + `mpz_verify::Transcript` which re-runs the real
   `mpz-zk-core` verifier over a transcript with `Δ`/keys as witness. `tests/verify_in_witness.rs`
   (5 tests, `--features mpz`): honest transcript verifies; corrupted gate key / assertion hash /
   input wire rejected. Notes in `backends/speakup/README.md`.
7. ✅ **Cross-verifier tooling** — `crates/steel-core/src/journal.rs` (the per-backend journal
   digest table: risc0/Ziren/SP1 `sha256`, Airbender `keccak256`; `ReceiptValidator` trait;
   `CrossVerifier` fan-in) and `contracts/src/ReceiptValidators.sol`
   (`Risc0ReceiptValidator`, `Sha256ReceiptValidator`, `AirbenderReceiptValidator`,
   `CompositeReceipts`) with 8 Rust + 11 Foundry tests. A consumer takes the journal as **bytes**
   and points its `receipts` at whichever adapter/composite matches the backend(s) it accepts.

**OQ-5 (settled)**: no `CommitmentVersion::Chained` — the outer commitment is the ordinary v0/v1
(or v3), and the inner statement rides in the journal tail (the same convention `CallProof`
already uses; the receipt authenticates the tail). This keeps `Steel.sol` untouched.

**OQ-6**: should `SteelVerifiedCommit` require the inner commitment to be about the *outer* header
(same block) or allow an *ancestor* (a chain)? The EIP-2935/EIP-4788 windows already bound how far
back the inner block may be; start with "any block inside the outer env's window" (which is what
`SteelVerifier` checks) and let the light-client arm cover older ones.

---

## 5. What is already true / harness facts

- `steel-core` builds for `wasm32-unknown-unknown` (verified 2026-12-28, `--no-default-features`).
- risc0 guest `env::verify` exists (assumption-based composition, `sys_verify_integrity`);
  `verify_integrity` for receipt-integrity paths.
- SP1 guest has `syscall_verify_sp1_proof` (`VERIFY_SP1_PROOF` ecall) updating
  `DEFERRED_PROOFS_DIGEST`.
- Ziren guest has `zkm_zkvm::lib::verify::verify_zkm_proof` (deferred proofs); precedent in
  `eth/utils/attest/rust/attest-ziren-guest` (two inner proofs, aggregate digest, 409k
  instructions, shrink proof exported separately).
- `SteelVerifier::new(&env).verify(&commitment)` is the in-guest commitment verifier already in
  `steel-core` (configID + EIP-2935 history contract / BLOCKHASH for v0, EIP-4788 beacon-roots for
  v1, nothing for v3); the host preflight mirror is `SteelVerifier::preflight`. EIP-2935 holds
  8191 block hashes and EIP-4788 holds 8191 beacon roots, so a nested v0/v1 check is bounded by
  the outer env's window.
- `steel-core::lightclient` exists with `BeaconHeader::hash_tree_root`, `fork_data_root`,
  `LightClientChain::verify`, `LightClientCommit: BlockHeaderCommit`, and a fail-closed BLS
  `hash_to_g2` stub; on-chain `Steel.sol` has `validateLightClientCommitment` + `LightClientAnchor`.
- `CallProof` journals already support a tail (`commitment ‖ abi_encode_params(CallResult[])`)
  and `ICallProofReceiptValidator` is the existing "receipt ⇒ journal bytes" seam — the nested
  inner-statement tail should reuse that convention.
