# Plan: PSE SpeakUp (research) + nested proof chaining (verify a Steel commitment inside a proof)

Two related additions, planned only (nothing implemented):

1. **Nested proof chaining**: a zkVM guest verifies a Steel commitment *inside* the proof, so one
   outer proof carries "this block's state was read, and here is the proof that the block is
   canonical". The motivating instance is **a SpeakUp proof verified inside a Ziren VM** (and the
   reverse: Steel commitment verification inside SpeakUp's verifier, where a *publicly verifiable*
   inner proof can be checked by an interactive VOLE verifier).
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
party's* half of the VOLE protocol inside another zkVM", which is where §3's nested-proof design
has to be concrete about what is checkable.

### 1.3 What a "SpeakUp proof" is, concretely, for integration purposes

| aspect | SpeakUp | consequence for us |
| --- | --- | --- |
| proof object | none (a transcript; verification state is the verifier's `Delta` + `Key`s) | there is no "seal" to put in a journal; a chain must carry the verifier's *transcript* or re-derive it |
| verifier | an online party | "verify in another VM" means running the verifier algorithm in that VM |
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

What is missing is the fourth: **a proof of a proof** — the outer guest receiving an inner proof
(risc0 receipt, Ziren compact-shrink, SP1 proof, LeanVM stage-3, …) and verifying it *inside* the
guest, then using the inner proof's committed statement as a fact of the outer one.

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
| SpeakUp | **no guest syscall** — the verifier is a *party* | See §3: the "proof" is a transcript, so the inner check is either (a) re-running the verifier party's half inside a *publicly verifiable* VM, or (b) having the prover reveal the verifier's `Delta`/`Key`s (breaks privacy and still needs the transcript). Either is a research question, not a syscall. |

So for the three publicly-verifiable backends, nested chaining is **mostly already in the VM** and
the work is a thin adapter + the composition semantics. That is the good news: the "verify a Steel
commitment in the proof" is not a new cryptographic construction, it is:

```text
outer guest:
  for each inner (program_id, journal):
      inner_verifier.verify(program_id, proof)        // one syscall
      let c = Commitment::from_journal(journal)       // decode, shared
      SteelVerifier::new(&env).verify(&c)             // or the light-client chain, §2.4
  ...apply the outer Steel state reads, commit the outer journal...
```

### 2.3 The nested-commitment design

There are two distinct things "nested proof chaining" can mean, and the plan should build both,
because they answer different questions:

**(a) Proof-level nesting (verify the inner *proof*).**
The outer guest verifies an inner proof and *uses its statement* (e.g. "the inner proof did a Steel
read and committed this commitment/journal"). The outer journal then contains the inner
statement digest (or the inner commitment) as a fact. This is the generic composition the attest
aggregator already does (`eth/utils/attest`): one proof attests a set of `(programId,
statementDigest)` pairs.

**(b) Commitment-level nesting (verify the *Ethereum* fact inside the proof).**
The inner proof is a *Steel* proof; the outer guest wants "the block is canonical", and verifies
it either by (i) a syscall to the inner proof (§2.2), or (ii) **light-client chaining** — the
`CommitmentVersion::LightClient` path already in `steel-core::lightclient`, which verifies a
sync-committee chain *inside* the proof with no inner proof at all. Light-client chaining is the
"cheap" form (no second VM), proof nesting is the "general" form (works for any statement, not
just beacon chains).

The plan: implement **(a)** as the `InnerProofVerifier` seam + one adapter per backend, and
express **(b)** as a `BlockHeaderCommit` that wraps an inner verifier (see the type below), so
"this block is canonical because an inner proof says so" composes with Steel's existing
`ComposeInput`/`EvmInput` machinery.

```rust
/// A commitment that an inner proof attests this block is canonical (nested chaining).
pub struct ChainedCommit<V: InnerProofVerifier> {
    verifier: V,
    program_id: B256,        // the inner Steel guest's image id / programVKey
    inner_proof: V::Proof,   // risc0 receipt / Ziren deferred proof / SP1 proof
    /// The inner proof's journal is the inner Steel commitment; the outer *also* does its own
    /// check (configID) and pins the inner commitment to this header.
}

impl<H, V: InnerProofVerifier> BlockHeaderCommit<H> for ChainedCommit<V> {
    fn commit(self, header: &Sealed<H>, config_id: B256) -> Commitment {
        let stmt = self.verifier.verify(self.program_id, &self.inner_proof).expect("inner proof");
        // the inner statement must be about *this* header: its commitment's digest == header hash
        assert_eq!(stmt.commitment.digest, header.seal());
        Commitment::new(/* version queued: Chained >= 4 */, header.number(), header.seal(), config_id)
    }
}
```

**On-chain side**: the nested commitment needs no new on-chain verification *if* the outer proof
is verified as usual (the outer journal's commitment is version 0/1/3 and the outer receipt is
checked); the inner proof's statement is only visible in the outer journal, so a consumer that
needs the inner statement must read it from the journal (like `CallProof`'s tail). Alternatively,
the outer journal can carry the inner statement digest, and the consumer checks "the outer receipt
for image X committed a journal whose tail is (innerProgramId, innerStatementDigest)". That is the
existing receipt-authenticates-journal rule (`PORTING.md` "Authenticating a journal on-chain").
No new Solidity verifier is needed if we keep the journal to the existing 96 bytes + a tail —
but a new `Steel.sol` branch *is* needed if we introduce `CommitmentVersion::Chained = 4`.

### 2.4 The SpeakUp-in-Ziren instance (the user's example)

The concrete case asked for: **a SpeakUp proof verified in a Ziren VM** — i.e. the Ziren guest is
the outer proof, and it must verify a SpeakUp proof. Because SpeakUp's proof is an *interactive
transcript with a designated verifier* (no NIZK, no seal), verifying it in Ziren means one of:

1. **Re-run the verifier party in Ziren.** The Ziren guest is given the full VOLE transcript (the
   messages the SpeakUp prover sent), the verifier's `Delta` (as a private witness), and the
   revealed values; it re-executes `mpz-zk`'s `Verifier::execute` + `check` per gate and the
   QuickSilver check, and asserts the revealed statement. This is *sound* and preserves SpeakUp's
   privacy w.r.t. the transcript only if the Ziren proof's own verifier does not see `Delta` — but
   the Ziren proof is publicly verifiable, so `Delta` would have to be revealed to the Ziren
   verifier, **which breaks SpeakUp's designated-verifier model**. ⇒ only usable when the outer
   proof is itself *also* designated-verifier / private (a Ziren proof in a trusted enclave? no —
   this is a real tension).
2. **Publish the verifier's commitment to the statement only.** The SpeakUp verifier already knows
   the revealed values and has checked the protocol interactively. The *chain* needs "the SpeakUp
   verifier accepted statement S". That is an attestation by a party, not a proof: a signature (or
   a ZK attestation) by the verifier over S. Then the Ziren guest verifies *that* (a signature /
   an inner proof), not the SPEAKUP transcript. This is the realistic composition: **SpeakUp
   proves to its verifier; the verifier (or a committee of verifiers) attests the accepted
   statement; Steel/Ziren chains the attestation.**
3. **A Fiat-Shamir transform of SpeakUp's transcript** would make it publicly verifiable but is a
   research project (and the docs deliberately do *not* do this: the whole point is interactive /
   designated-verifier).

So the honest plan is:

- **Nested proofs (generic)**: build the `InnerProofVerifier` seam and wire it for risc0, Ziren,
  SP1 (all three have a native in-guest verify syscall). This gives "verify a Steel commitment in
  the proof" today, for the three publicly-verifiable backends.
- **SpeakUp (research)**: document the two compatible compositions — (i) **SpeakUp as a Steel
  client** (prove private predicates over Steel state; wasm32 build path), and (ii) **SpeakUp
  statements chained via an attestation** (the verifier's accepted public statement is what the
  chain sees; the interactive proof stays between prover and verifier). Do **not** promise
  "verify a SpeakUp proof inside Ziren" as a syscall — it is a research question with a known
  soundness tension (§2.4(1)), and the plan should say so plainly.

### 2.5 Deliverables (nested proofs)

| path | what |
| --- | --- |
| `crates/steel-core/src/nested.rs` | `InnerProofStatement`, `InnerProofVerifier`, `InnerProofError`, `ChainedCommit` (a `BlockHeaderCommit`), journal tail encoding for the inner statement |
| `crates/steel-core/src/lib.rs` | `CommitmentVersion::Chained = 4` (if the commitment version carries it) |
| `backends/risc0/core/` | `Risc0InnerVerifier`: `env::verify(image_id, journal)` (assumption) + receipt-integrity variant |
| `backends/ziren/core/` | `ZirenInnerVerifier`: `verify_zkm_proof(vk_words, pv_digest)` (deferred proofs) |
| `backends/sp1/core/` | `Sp1InnerVerifier`: `syscall_verify_sp1_proof(vk_digest, pv_digest)` |
| `crates/steel-core/src/nested/tests` | unit tests with a fake verifier (statement → commitment) |
| `backends/*/methods/tests/nested.rs` | e2e: an inner Steel guest proof verified in the outer guest, on each backend |
| `contracts/src/Steel.sol` | `validateChainedCommitment` (version 4): configID + digest check against `header.number()` (the digest is the *execution block hash*, same as version 0; the "why canonical" is the inner proof, visible in the journal tail) |
| `conformance/src/nested.rs` | a shared vector: inner Steel read + outer proof committing `(innerProgramId, innerStatementDigest)` |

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
| proof | **none** — verification is the verifier party's runtime check (`Verifier::check`) |

So a SpeakUp "backend" is not a journal-committing VM in the Steel sense: there is no receipt to
verify on-chain. The useful deliverable is a **SpeakUp guest crate** (`backends/speakup/guest`)
that demonstrates a private Steel read (a wasm32 build of the Steel verification path, with the
public/private memory split exposed to `mpz`), plus the VCI-based transport. It is research output,
not a production backend, and should not be advertised as one.

### 3.1 Deliverables (SpeakUp research)

| path | what |
| --- | --- |
| `backends/speakup/README.md` | the research note: the model, what composes, what cannot (the §2.4 tension), and the wasm32 build recipe |
| `backends/speakup/guest/` | a SpeakUp guest crate over `mpz-vm-sys` that stages a block header + a private account witness, verifies the Steel commitment / MPT path, and reveals only the verdict + commitment |
| `crates/steel-core` | no change required for the guest, if the `wasm32` build stays green (§2.6 OQ-4) |

---

## 4. Order

1. **Nested-proof seam** (`crates/steel-core/src/nested.rs`, `InnerProofVerifier`,
   `ChainedCommit`) + fake-verifier unit tests. No backend work yet.
2. **risc0 adapter** (`env::verify`, assumption) + an e2e test (inner Steel read, outer guest
   verifies the inner receipt). This is the smallest true "Steel commitment verified in the proof".
3. **Ziren + SP1 adapters** (`verify_zkm_proof` / `syscall_verify_sp1_proof`, deferred proofs) +
   e2e, mirroring `eth/utils/attest/rust/attest-ziren-guest`'s two-inner-proofs pattern.
4. **`Steel.sol` version 4** + journal tail + Foundry tests (or keep version 0 and carry the
   inner statement only in the tail — decide when the seam exists; see OQ-5).
5. **Light-client arm**: implement the ETH2 `hash_to_g2` (or plug in a vetted BLS12-381
   implementation) so `CommitmentVersion::LightClient` verifies real sync-committee updates; then a
   nested test can prove a *historical* block via the light client inside the proof.
6. **SpeakUp research spike** (§3) in parallel: read the demo's `speakup-wasm` + a wasm32 Steel
   build, write the research note, decide whether a guest crate is worth it.

**OQ-5**: whether a nested commitment deserves `CommitmentVersion::Chained = 4` (a new on-chain
dispatch + Solidity validator) or is "version 0 + a journal tail carrying the inner statement".
The tail is cheaper (no new contract branch) and matches `CallProof`'s segmented tail; the version
is more explicit. Lean: tail, unless the digest's *meaning* differs (a nested block hash is still
a block hash for `validateBlockCommitment`; the inner proof is the extra evidence).

**OQ-6**: should `ChainedCommit` require the inner statement's commitment to equal the *outer*
header (as the sketch does), or allow the inner proof to be about an *ancestor* (a chain of
blocks)? The light-client module already does multi-hop; the nested arm can start single-hop and
compose.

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
- `steel-core::lightclient` exists with `BeaconHeader::hash_tree_root`, `fork_data_root`,
  `LightClientChain::verify`, `LightClientCommit: BlockHeaderCommit`, and a fail-closed BLS
  `hash_to_g2` stub; on-chain `Steel.sol` has `validateLightClientCommitment` + `LightClientAnchor`.
- `CallProof` journals already support a tail (`commitment ‖ abi_encode_params(CallResult[])`)
  and `ICallProofReceiptValidator` is the existing "receipt ⇒ journal bytes" seam — the nested
  inner-statement tail should reuse that convention.
