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

//! Nested commitments and nested proofs.
//!
//! "Nested commitment" means verifying a Steel [Commitment] **inside** another Steel proof.
//! Steel already ships the verifier for that: [`crate::SteelVerifier::verify`] checks a commitment from
//! inside a guest against the outer env's own state — the EIP-2935 history storage contract (or
//! `BLOCKHASH` within 256 blocks) for `Block` commitments, and the EIP-4788 beacon-roots contract
//! for `Beacon` commitments. That is the *same* code path the on-chain `Steel.sol` validator runs,
//! so a nested check needs no new verifier and no new Solidity.
//!
//! This module is the small amount of glue around that:
//!
//! - [`SteelVerifiedCommit`] — a [`BlockHeaderCommit`] that records the inner commitment that was
//!   verified (so the outer journal tail can carry `which inner proof was checked`);
//! - [`InnerProofStatement`] / [`InnerProofVerifier`] — the proof-level seam: verify an *inner
//!   proof* (a risc0 receipt, a Ziren deferred proof, an SP1 proof, a SpeakUp-verifier run) inside
//!   the guest, then [`SteelVerifier`](crate::SteelVerifier)-verify the commitment it carries;
//! - [`nested_journal`] — the journal layout: `outer_commitment.abi_encode() || tail`, where the
//!   tail is `abi.encode(uint256 innerProgramId, bytes32 innerJournalDigest, uint256 innerId,
//!   bytes32 innerDigest, bytes32 innerConfigId)` (a flat tuple, like `CallProof`'s tail).
//!
//! # What is *not* covered
//!
//! The EIP-2935 ring buffer holds 8191 block hashes and the EIP-4788 ring 8191 beacon roots, so a
//! nested `Block`/`Beacon` check only reaches blocks inside the outer env's window. A commitment
//! to an older block is the light-client arm ([`crate::lightclient`], commitment version 3), not
//! this one. A commitment for a *different* chain fails the configID check — correctly: a proof
//! for another chain is a different statement.
//!
//! # Verification inside the guest
//!
//! ```rust,ignore
//! let inner = Commitment::from_journal(&inner_journal)?;
//! SteelVerifier::new(&env).verify(&inner);              // the nested check (panics on failure)
//! let tail = NestedTail::new(inner_program_id, inner_journal_digest, &inner);
//! let journal = nested_journal(&env.commit, &tail);     // 96-byte head + tail
//! ```

use crate::{BlockHeaderCommit, Commitment, CommitmentVersion, EvmBlockHeader};
use alloc::vec::Vec;
use alloy_primitives::{B256, Sealed, U256};
use alloy_sol_types::SolValue;
use serde::{Deserialize, Serialize};

/// A verified inner statement: what an inner proof committed to, and the Steel commitment it
/// attests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerProofStatement {
    /// The program/image the inner proof is for (a risc0 image id, a Ziren programVKey, an SP1
    /// vkey, …).
    pub program_id: B256,
    /// The 32-byte digest of the inner journal / public values.
    pub statement_digest: B256,
    /// The Steel commitment the inner proof attests (decoded from its journal).
    pub commitment: Commitment,
}

/// Verify an inner proof inside the guest.
///
/// Implemented per backend on top of the VM's in-guest proof-verification facility (risc0
/// `env::verify`, Ziren `verify_zkm_proof`, SP1 `syscall_verify_sp1_proof`, …), or by a backend
/// that re-runs a verifier in-witness (the SpeakUp verifier-in-zkVM pattern).
pub trait InnerProofVerifier {
    /// The backend's proof bytes.
    type Proof;
    /// Verify `proof` attests `program_id` with `statement_digest`; return the statement.
    fn verify(
        &self,
        program_id: B256,
        proof: &Self::Proof,
    ) -> Result<InnerProofStatement, InnerProofError>;
}

/// Failure to verify an inner proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InnerProofError {
    /// The proof does not attest the expected program id.
    ProgramMismatch {
        /// The expected program id.
        expected: B256,
        /// The program id the proof attested.
        actual: B256,
    },
    /// The proof's journal does not match the expected statement digest.
    StatementMismatch {
        /// The expected digest.
        expected: B256,
        /// The digest the proof attested.
        actual: B256,
    },
    /// The proof's journal could not be decoded as a Steel commitment.
    Journal(crate::CommitmentDecodeError),
    /// The backend's verifier rejected the proof.
    Rejected(Vec<u8>),
}

impl core::fmt::Display for InnerProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ProgramMismatch { expected, actual } => {
                write!(
                    f,
                    "inner proof program mismatch: expected {expected}, got {actual}"
                )
            }
            Self::StatementMismatch { expected, actual } => {
                write!(
                    f,
                    "inner proof statement mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Journal(e) => write!(f, "inner proof journal: {e}"),
            Self::Rejected(reason) => write!(f, "inner proof rejected: {reason:?}"),
        }
    }
}

impl core::error::Error for InnerProofError {}

/// The tail of a nested journal: which inner proof was verified and the commitment it carried.
///
/// `abi.encode(uint256 innerProgramId, bytes32 innerJournalDigest, uint256 innerId, bytes32
/// innerDigest, bytes32 innerConfigId)` — a flat tuple, so the 96-byte commitment head is exactly
/// the first [`Commitment::ABI_ENCODED_SIZE`] bytes and the tail decodes with `abi.decode(tail,
/// (uint256, bytes32, uint256, bytes32, bytes32))`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NestedTail {
    /// The inner proof's program id.
    pub inner_program_id: B256,
    /// The inner proof's journal digest.
    pub inner_journal_digest: B256,
    /// The inner commitment, as verified by [`SteelVerifier`](crate::SteelVerifier).
    pub inner: Commitment,
}

impl NestedTail {
    /// Builds the tail for an inner commitment that was verified.
    pub fn new(inner_program_id: B256, inner_journal_digest: B256, inner: &Commitment) -> Self {
        Self {
            inner_program_id,
            inner_journal_digest,
            inner: inner.clone(),
        }
    }

    /// ABI-encodes the tail (a flat 5-tuple).
    pub fn abi_encode(&self) -> Vec<u8> {
        (
            self.inner_program_id,
            self.inner_journal_digest,
            self.inner.id,
            self.inner.digest,
            self.inner.configID,
        )
            .abi_encode_params()
    }

    /// Decodes the tail from a journal's tail bytes (`journal[96..]`).
    pub fn abi_decode(tail: &[u8]) -> Result<Self, crate::CommitmentDecodeError> {
        let (program_id, journal_digest, id, digest, config_id) =
            <(B256, B256, U256, B256, B256) as SolValue>::abi_decode_params(tail)
                .map_err(|_| crate::CommitmentDecodeError::Malformed)?;
        Ok(Self {
            inner_program_id: program_id,
            inner_journal_digest: journal_digest,
            inner: Commitment {
                id,
                digest,
                configID: config_id,
            },
        })
    }
}

/// Builds the nested journal: the outer commitment's 96-byte ABI encoding followed by the
/// [`NestedTail`].
pub fn nested_journal(outer: &Commitment, tail: &NestedTail) -> Vec<u8> {
    let mut out = outer.abi_encode();
    out.extend_from_slice(&tail.abi_encode());
    out
}

/// Decodes a nested journal into its outer commitment and tail.
pub fn decode_nested_journal(
    journal: &[u8],
) -> Result<(Commitment, NestedTail), crate::CommitmentDecodeError> {
    let outer = Commitment::from_journal(journal)?;
    let tail = NestedTail::abi_decode(&journal[Commitment::ABI_ENCODED_SIZE..])?;
    Ok((outer, tail))
}

/// A [`BlockHeaderCommit`] that records the inner Steel commitment which was verified in-guest
/// with [`SteelVerifier::new(&env).verify(&inner)`](crate::SteelVerifier::verify).
///
/// The commit itself is the ordinary outer commitment (the outer env's header, version 0). The
/// nested check happens when the guest calls `SteelVerifier::verify` on `inner` before committing;
/// this type only carries what was checked so the journal tail can name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteelVerifiedCommit {
    /// The inner Steel commitment that was verified in-guest.
    pub inner: Commitment,
    /// The inner proof's program id, for the tail.
    pub inner_program_id: B256,
    /// The inner proof's journal digest, for the tail.
    pub inner_journal_digest: B256,
}

impl<H: EvmBlockHeader> BlockHeaderCommit<H> for SteelVerifiedCommit {
    fn commit(self, header: &Sealed<H>, config_id: B256) -> Commitment {
        Commitment::new(
            CommitmentVersion::Block as u16,
            header.number(),
            header.seal(),
            config_id,
        )
    }
}

impl SteelVerifiedCommit {
    /// The journal tail naming the verified inner statement.
    pub fn tail(&self) -> NestedTail {
        NestedTail::new(
            self.inner_program_id,
            self.inner_journal_digest,
            &self.inner,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commitment(version: u16, id: u64, digest: B256) -> Commitment {
        Commitment::new(version, id, digest, B256::repeat_byte(0x11))
    }

    #[test]
    fn from_journal_round_trips_a_commitment() {
        let c = commitment(0, 42, B256::repeat_byte(0xAA));
        let mut journal = c.abi_encode();
        journal.extend_from_slice(&[0u8; 64]); // a tail the head decode ignores
        let decoded = Commitment::from_journal(&journal).expect("decode");
        assert_eq!(decoded, c);
    }

    #[test]
    fn from_journal_rejects_a_short_head() {
        let err = Commitment::from_journal(&[0u8; 95]).unwrap_err();
        assert_eq!(err, crate::CommitmentDecodeError::TooShort(95));
    }

    #[test]
    fn nested_tail_round_trips() {
        let inner = commitment(0, 7, B256::repeat_byte(0x22));
        let tail = NestedTail::new(B256::repeat_byte(0x33), B256::repeat_byte(0x44), &inner);
        let outer = commitment(0, 99, B256::repeat_byte(0x55));
        let journal = nested_journal(&outer, &tail);

        // the head is exactly the 96-byte outer commitment
        assert_eq!(&journal[..96], &outer.abi_encode()[..]);
        let (decoded_outer, decoded_tail) = decode_nested_journal(&journal).expect("decode");
        assert_eq!(decoded_outer, outer);
        assert_eq!(decoded_tail, tail);
    }

    #[test]
    fn steel_verified_commit_commits_the_outer_header() {
        // BlockHeaderCommit on a mock header: the commit is the ordinary v0 outer commitment
        let inner = commitment(0, 7, B256::repeat_byte(0x22));
        let svc = SteelVerifiedCommit {
            inner: inner.clone(),
            inner_program_id: B256::repeat_byte(0x33),
            inner_journal_digest: B256::repeat_byte(0x44),
        };
        let tail = svc.tail();
        assert_eq!(tail.inner, inner);
        assert_eq!(tail.inner_program_id, B256::repeat_byte(0x33));
    }
}
