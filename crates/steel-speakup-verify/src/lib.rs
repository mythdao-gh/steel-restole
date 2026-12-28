// Copyright 2026 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! PSE SpeakUp research spike: **run the SpeakUp verifier inside a zkVM**.
//!
//! SpeakUp (PSE's VOLE-based Wasm zkVM, `privacy-ethereum/speakup`, built on `privacy-ethereum/mpz`)
//! is an *interactive, designated-verifier* proof system: there is no NIZK proof object, and the
//! verifier holds a secret MAC key `Δ` (plus the VOLE key tape) that it uses to check the prover's
//! transcript. That makes a SpeakUp acceptance non-portable: only the party holding `Δ` can check
//! it, and only during the interactive session.
//!
//! This crate is the spike for making an acceptance **portable**: run the SpeakUp *verifier*
//! inside a zkVM, with `Δ` and the VOLE transcript as **private witness**. The prover is then the
//! only entity that knows the designated-verifier secret, and the outer zkVM's verifier only
//! checks the zkVM proof — it never learns `Δ`. What the outer journal commits to is only what the
//! SpeakUp guest *revealed*: the program id and the revealed statement digest.
//!
//! ```text
//! outer zkVM guest — private witness: Δ, key tape, adjust tape, proof, challenge seed, …
//!   input (public):  speakup program id, the transcript
//!   run:  the mpz verifier over the transcript  (see [`verify`], `mpz` feature)
//!   check: w + b == u + Δ·v  and  asserted-wire hash matches
//!   commit: SpeakUpStatement { program_id, statement_digest }
//! ```
//!
//! The `mpz` cargo feature pulls the real `mpz-zk-core` / `mpz-fields` / `mpz-circuits` crates and
//! turns on the actual re-run; without it (the default) this crate only provides the
//! statement/journal layout, so the host workspace keeps building without the mpz dependency
//! graph. See `tests/verify_in_witness.rs` for the proof-of-concept proof + verify round trip
//! (honest transcript accepted; corrupted triple / corrupted assertion rejected).
//!
//! # What this does *not* fix
//!
//! - The verifier's whole input must be derivable from the witness + the transcript. Any
//!   verifier-local randomness that is not in the transcript must itself become part of the
//!   witness (fine for soundness: the witness is hidden), so the portable statement is "given
//!   this transcript, the SpeakUp verifier accepts this revealed statement".
//! - The cost is the SpeakUp verifier's linear pass inside the outer zkVM: the QuickSilver check
//!   over every multiplication and the memory-checking permutation products (mpz's docs quote
//!   ~1 sVOLE per AND gate, ~96 sVOLE per RAM access).

use alloy_primitives::B256;
use alloy_sol_types::SolValue;
use serde::{Deserialize, Serialize};

/// The 32-byte digest of the SpeakUp guest's revealed statement.
///
/// The SpeakUp guest explicitly `reveal`s values through the VCI (`mpz-vm-sys::reveal`); this is
/// the digest of exactly those revealed bytes — the only thing a verifier learns.
pub type StatementDigest = B256;

/// The **portable** statement an acceptance commits to: which SpeakUp program ran, and the
/// digest of what it revealed.
///
/// The designated-verifier secret `Δ` is never part of this record — it lives only in the
/// zkVM proof's private witness, which is the whole point of running the verifier in-witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeakUpStatement {
    /// The SpeakUp guest program's identifier (e.g. the hash of its wasm module).
    pub program_id: B256,
    /// The digest of the values the guest revealed.
    pub statement_digest: StatementDigest,
}

impl SpeakUpStatement {
    /// The ABI encoding committed by the outer zkVM guest (two `bytes32` words = 64 bytes).
    pub fn abi_encode(&self) -> Vec<u8> {
        (self.program_id, self.statement_digest).abi_encode()
    }

    /// Decodes a statement from the journal bytes (the `SpeakUpStatement` head of the outer
    /// journal).
    pub fn from_journal(journal: &[u8]) -> Result<Self, StatementDecodeError> {
        if journal.len() < 64 {
            return Err(StatementDecodeError::TooShort(journal.len()));
        }
        let (program_id, statement_digest) = <(B256, B256) as SolValue>::abi_decode(&journal[..64])
            .map_err(|_| StatementDecodeError::Malformed)?;
        Ok(Self {
            program_id,
            statement_digest,
        })
    }
}

/// Failure to decode a [`SpeakUpStatement`] from a journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementDecodeError {
    /// The journal is shorter than the 64-byte statement head.
    TooShort(usize),
    /// The statement head is not a valid ABI encoding of `(bytes32, bytes32)`.
    Malformed,
}

impl core::fmt::Display for StatementDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort(len) => {
                write!(f, "journal too short for a SpeakUp statement: {len} < 64")
            }
            Self::Malformed => f.write_str("journal statement head is not valid ABI"),
        }
    }
}

impl core::error::Error for StatementDecodeError {}

/// Why a SpeakUp transcript did not verify in-witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The quick-silver accumulation check failed (`w + b != u + Δ·v`): a corrupt triple / tape.
    AccumulationMismatch,
    /// The asserted-wire hash does not match the proof's.
    AssertionsMismatch,
    /// The verifier reported a tape-length / consumption error.
    Tape(String),
    /// The proof's polynomial-check coefficients did not verify.
    Polynomial(String),
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AccumulationMismatch => f.write_str("SpeakUp accumulation check failed"),
            Self::AssertionsMismatch => f.write_str("SpeakUp assertion hash mismatch"),
            Self::Tape(s) => write!(f, "SpeakUp verifier tape error: {s}"),
            Self::Polynomial(s) => write!(f, "SpeakUp polynomial check failed: {s}"),
        }
    }
}

impl core::error::Error for VerifyError {}

/// The `mpz`-backed verifier: re-runs the SpeakUp (mpz `zk-core`) verifier in-witness.
///
/// Enabled by the `mpz` feature because it pulls the mpz crates (which are `std`-only).
#[cfg(feature = "mpz")]
pub mod mpz_verify {
    use super::VerifyError;
    use mpz_circuits::sha256::compress;
    use mpz_fields::gf2_128::Gf2_128;
    use mpz_zk_core::{Proof, Verifier, VerifierOutput, vope_sender};
    use rand_chacha::{ChaCha12Rng, rand_core::SeedableRng};

    /// One SpeakUp verifier transcript: the prover's proof plus the verifier's secret material.
    ///
    /// Every field here is **private witness** when this runs inside a zkVM: `delta` (the MAC
    /// key, the designated-verifier secret), the wire tapes (`msg_wires`, `state_wires`,
    /// `gate_keys`), the commitment `adjust`, the VOPE keys and the challenge seed. The only
    /// public output is what the SpeakUp guest revealed.
    ///
    /// The circuit is mpz's `sha256::compress` (a 512-bit message and a 256-bit state) — the
    /// concrete circuit mpz's own `zk-core` tests exercise, enough to demonstrate the verifier
    /// re-run in-witness without dragging in the whole `mpz-vm-zk` Wasm interpreter.
    #[derive(Debug, Clone)]
    pub struct Transcript {
        /// The verifier's secret MAC key Δ (LSB set).
        pub delta: Gf2_128,
        /// The verifier's wires for the 512-bit message (one key per bit).
        pub msg_wires: Vec<Gf2_128>,
        /// The verifier's wires for the 256-bit state.
        pub state_wires: Vec<Gf2_128>,
        /// The verifier's key tape for the AND gates (one per gate).
        pub gate_keys: Vec<Gf2_128>,
        /// The commitment adjustment bits (prover → verifier), one per AND gate.
        pub adjust: Vec<bool>,
        /// The prover's masked proof.
        pub proof: Proof,
        /// The VOPE sender keys (verifier-side, folded into `b`).
        pub vope_keys: [Gf2_128; 128],
        /// The challenge-stream seed (`chi`), public.
        pub chi: [u8; 32],
    }

    impl Transcript {
        /// Runs the SpeakUp verifier over this transcript:
        ///
        /// 1. build the verifier with `Δ`, the gate-key tape, the adjustment tape and the
        ///    challenge stream;
        /// 2. evaluate the circuit (`sha256::compress`) on the committed wires;
        /// 3. accept iff `w + b == u + Δ·v` and the asserted-wire hashes match.
        ///
        /// Returns `Ok(())` iff the transcript verifies. The designated-verifier secret never
        /// leaves this call; a caller running inside a zkVM keeps it in the witness.
        pub fn verify(&self) -> Result<(), VerifyError> {
            if self.msg_wires.len() != 512 || self.state_wires.len() != 256 {
                return Err(VerifyError::Tape(format!(
                    "input wire lengths: msg={} state={}",
                    self.msg_wires.len(),
                    self.state_wires.len()
                )));
            }
            if self.gate_keys.len() != self.adjust.len() {
                return Err(VerifyError::Tape(format!(
                    "tape length mismatch: keys={} adjust={}",
                    self.gate_keys.len(),
                    self.adjust.len()
                )));
            }

            let rng = ChaCha12Rng::from_seed(self.chi);
            let mut verifier = Verifier::new(self.delta, &self.gate_keys, &self.adjust, rng)
                .map_err(|e| VerifyError::Tape(e.to_string()))?;

            let msg_wires: [Gf2_128; 512] = self
                .msg_wires
                .clone()
                .try_into()
                .map_err(|_| VerifyError::Tape("msg wires".into()))?;
            let state_wires: [Gf2_128; 256] = self
                .state_wires
                .clone()
                .try_into()
                .map_err(|_| VerifyError::Tape("state wires".into()))?;

            let _out = compress(&mut verifier, msg_wires, state_wires);

            let VerifierOutput { w, assertions, .. } = verifier
                .finish()
                .map_err(|e| VerifyError::Tape(e.to_string()))?;

            let b = vope_sender(&self.vope_keys);
            if assertions != self.proof.assertions {
                return Err(VerifyError::AssertionsMismatch);
            }
            if w + b != self.proof.u + self.delta * self.proof.v {
                return Err(VerifyError::AccumulationMismatch);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_journal_round_trips() {
        let s = SpeakUpStatement {
            program_id: B256::repeat_byte(0x11),
            statement_digest: B256::repeat_byte(0x22),
        };
        let j = s.abi_encode();
        assert_eq!(j.len(), 64);
        assert_eq!(SpeakUpStatement::from_journal(&j).unwrap(), s);
    }

    #[test]
    fn statement_from_short_journal_rejected() {
        assert_eq!(
            SpeakUpStatement::from_journal(&[0u8; 63]).unwrap_err(),
            StatementDecodeError::TooShort(63)
        );
    }
}
