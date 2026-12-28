# SpeakUp research spike (PSE) + cross-verifier tooling

Status: research spike landed (`crates/steel-speakup-verify`, `--features mpz` tests green);
cross-verifier tooling landed (`crates/steel-core/src/journal.rs`, `contracts/src/ReceiptValidators.sol`).
See `PLAN-speakup-nested-proofs.md` for the full plan and the design rationale.

## What SpeakUp is

[PSE SpeakUp](https://privacy-ethereum.github.io/speakup/) is a **VOLE-based, interactive,
designated-verifier zkVM** for WebAssembly, built on
[`privacy-ethereum/mpz`](https://github.com/privacy-ethereum/mpz) (Wolverine / Mac'n'Cheese /
QuickSilver lineage, Ferret sVOLE expansion over SoftSpoken-OT over Chou-Orlandi base OT).

- **The verifier holds a secret** (`Δ`, the MAC key; plus the key tape and the challenge seed).
  There is no NIZK proof object and no on-chain verifier — verification happens *during* the
  protocol session, by the verifier party.
- **The output is only what the guest `reveal`s** (the VCI `reveal` host call in `mpz-vm-sys`).
- Cost model: linear prover, linear verifier; the docs quote ~1 sVOLE per AND gate, ~96 sVOLE per
  RAM access (public-trace instructions are much cheaper than private-trace ones).

## The spike: run the verifier inside a zkVM (`crates/steel-speakup-verify`)

Because the verifier is just code over a transcript with a secret witness, it can be **proven
rather than run**:

```text
outer zkVM guest (Ziren / risc0 / SP1) — private witness: Δ, key tapes, adjust, challenge seed
  public input:  SpeakUp program id, transcript
  run:  the mpz verifier over the transcript            (Transcript::verify)
  check: w + b == u + Δ·v  and  assertion hash matches
  commit: SpeakUpStatement { program_id, statement_digest }   (64 bytes)
```

The prover is the only entity that knows `Δ`; the outer zkVM's verifier only checks the zkVM
proof, so a SpeakUp acceptance becomes **portable** without ever revealing the designated-verifier
secret.

What is in the crate:

- `SpeakUpStatement` — the portable statement `(program_id, statement_digest)`, with
  `abi_encode` / `from_journal` (64-byte head).
- `mpz_verify::Transcript` (`mpz` feature) — the real mpz verifier re-run: builds
  `mpz_zk_core::Verifier::new(Δ, gate_keys, adjust, rng)`, evaluates `mpz_circuits::sha256::compress`
  on the committed wires, and accepts iff `w + b == u + Δ·v` and the assertion hash matches.
  `VerifyError::{AccumulationMismatch, AssertionsMismatch, Tape, Polynomial}`.
- `tests/verify_in_witness.rs` (`--features mpz`) — a real mpz transcript (the same
  `sha256::compress` fixture mpz's own `zk-core` tests use): honest verifies; a corrupted gate
  key, assertion hash, or input wire is rejected.

Run it: `cargo test -p steel-speakup-verify --features mpz`.

## What this does *not* fix

- Every verifier input must be derivable from the transcript + witness. Any verifier-local
  randomness not in the transcript becomes part of the witness (fine: the witness is hidden).
- The cost is the SpeakUp verifier's linear pass inside the outer zkVM (the QuickSilver check over
  the transcript).
- This spike re-runs the mpz `zk-core` verifier over a concrete circuit (`sha256::compress`); the
  full `mpz-vm-zk` Wasm-interpreter verifier is the same shape but larger — the next step if the
  spike is picked up.

## Cross-verifier tooling

A Steel journal is `commitment.abi_encode() || tail`; the **bytes** are the same for every
backend, but each VM commits a **different digest** of them:

| backend | digest of the journal |
| --- | --- |
| risc0 | `sha256(journal)` |
| Ziren | `sha256(journal)` |
| SP1 | `sha256(journal)` |
| Airbender | `keccak256(journal)` (8 little-endian words) |

- **Rust** (`crates/steel-core/src/journal.rs`): `Backend::{Risc0, Ziren, Sp1, Airbender}`,
  `journal_digest`, `airbender_journal_words`, `all_journal_digests`, `ReceiptValidator` (the
  Rust mirror of `ICallProofReceiptValidator`), and `CrossVerifier` (accept a receipt from any
  configured backend).
- **Solidity** (`contracts/src/ReceiptValidators.sol`): `Risc0ReceiptValidator`,
  `Sha256ReceiptValidator` (Ziren/SP1), `AirbenderReceiptValidator`, and `CompositeReceipts`
  (fan-in: accept if any configured adapter accepts). 11 Foundry tests in
  `contracts/test/ReceiptValidators.t.sol`.

A consumer (`CallProofVerifier`, `LightClientAnchor`, `BatchHard`) takes the journal as **bytes**
and points its `receipts` at whichever adapter (or the composite) matches the backend(s) it
accepts — no consumer code changes when the backend changes.
