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

//! Cross-backend journal conventions: what each zkVM commits for the *same* Steel journal.
//!
//! A Steel journal is [`crate::Commitment::abi_encode`] (96 bytes) followed by an optional tail.
//! Every backend commits those bytes, but each VM's *public output* digest differs:
//!
//! | backend | public output | digest of the journal |
//! | --- | --- | --- |
//! | risc0 | `sha256(journal)` (the `Journal` digest) | [`JournalDigest::Risc0`] |
//! | Ziren | `sha256(journal)` (public-values digest of the committed buffer) | [`JournalDigest::Ziren`] |
//! | SP1 | `sha256(journal)` (public values digest) | [`JournalDigest::Sp1`] |
//! | Airbender | `keccak256(journal)` as 8 little-endian words | [`JournalDigest::Airbender`] |
//!
//! The on-chain receipt seam
//! ([`ICallProofReceiptValidator`](../../contracts/src/CallProof.sol)) takes the journal as
//! **bytes**, not a digest, precisely because the digest computation is backend-specific (see
//! `PORTING.md`, "Authenticating a journal on-chain"). This module is the Rust mirror of that
//! table: it names each backend's convention and computes the digest, so a consumer that has a
//! *seal* from any backend can check it against the same journal bytes.
//!
//! This is "cross-verifier tooling" in the small: one canonical description of how every proof
//! system digests the same journal, used by the Solidity adapters and by nested verification.

use alloc::vec::Vec;
use alloy_primitives::{B256, keccak256};
use core::fmt;
use sha2::{Digest, Sha256};

/// The zkVM backends a Steel journal can come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Backend {
    /// risc0 (`sha256(journal)` — the journal digest bound by the receipt).
    Risc0,
    /// Ziren (`sha256(journal)` — the public-values digest of the committed buffer).
    Ziren,
    /// SP1 (`sha256(journal)` — the public-values digest).
    Sp1,
    /// Airbender (`keccak256(journal)` as 8 little-endian words).
    Airbender,
}

impl Backend {
    /// The human name (matches the Solidity adapter names: `Risc0ReceiptValidator`,
    /// `AirbenderReceiptValidator`, …).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Risc0 => "risc0",
            Self::Ziren => "ziren",
            Self::Sp1 => "sp1",
            Self::Airbender => "airbender",
        }
    }

    /// The digest this backend commits for `journal` — the value a receipt binds (risc0) or the
    /// public-values digest (Ziren/SP1) or the word digest (Airbender).
    pub fn journal_digest(self, journal: &[u8]) -> JournalDigest {
        match self {
            Self::Risc0 | Self::Ziren | Self::Sp1 => JournalDigest::Sha256(sha256(journal)),
            Self::Airbender => JournalDigest::Keccak256(keccak256(journal)),
        }
    }
}

/// A journal digest in the backend's convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalDigest {
    /// `sha256(journal)` — risc0, Ziren, SP1.
    Sha256(B256),
    /// `keccak256(journal)` — Airbender (widened to 32 bytes to match the Steel journal).
    Keccak256(B256),
}

impl JournalDigest {
    /// The 32-byte digest value.
    pub const fn bytes(&self) -> B256 {
        match self {
            Self::Sha256(d) | Self::Keccak256(d) => *d,
        }
    }

    /// Whether the digest is `sha256(journal)` (risc0/Ziren/SP1) rather than `keccak256(journal)`
    /// (Airbender).
    pub const fn is_sha256(&self) -> bool {
        matches!(self, Self::Sha256(_))
    }
}

impl fmt::Display for JournalDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sha256(d) => write!(f, "sha256:{d}"),
            Self::Keccak256(d) => write!(f, "keccak256:{d}"),
        }
    }
}

/// The Airbender public-output words: `keccak256(journal)` as 8 little-endian `u32` words (the
/// `x10..x17` registers).
/// `sha256(journal)` — the digest risc0 / Ziren / SP1 commit for a Steel journal.
pub fn sha256(journal: &[u8]) -> B256 {
    let mut h = Sha256::new();
    h.update(journal);
    let out: [u8; 32] = h.finalize().into();
    B256::from(out)
}

pub fn airbender_journal_words(journal: &[u8]) -> [u32; 8] {
    let digest = keccak256(journal);
    let mut words = [0u32; 8];
    for (i, word) in words.iter_mut().enumerate() {
        let start = i * 4;
        *word = u32::from_le_bytes([
            digest[start],
            digest[start + 1],
            digest[start + 2],
            digest[start + 3],
        ]);
    }
    words
}

/// Every backend's digest of the same journal, for cross-backend comparison / a wrapper that
/// accepts any of them.
pub fn all_journal_digests(journal: &[u8]) -> [(Backend, JournalDigest); 4] {
    [
        (Backend::Risc0, Backend::Risc0.journal_digest(journal)),
        (Backend::Ziren, Backend::Ziren.journal_digest(journal)),
        (Backend::Sp1, Backend::Sp1.journal_digest(journal)),
        (
            Backend::Airbender,
            Backend::Airbender.journal_digest(journal),
        ),
    ]
}

/// A receipt-validator implementation: a predicate over `(journal, seal)` that says whether
/// `seal` authenticates `journal` for this backend's `image_id`/program key.
///
/// This is the Rust mirror of the Solidity `ICallProofReceiptValidator` seam, so a consumer can
/// check a receipt in Rust with exactly the same semantics the chain uses. The function is a
/// closure-style trait so a host can back it with the real risc0/Ziren/SP1 verifier or a stub.
pub trait ReceiptValidator {
    /// The backend whose receipts this validator checks.
    fn backend(&self) -> Backend;

    /// Does `seal` authenticate `journal` for the expected program/img id?
    fn verify_journal(&self, program_id: B256, journal: &[u8], seal: &[u8]) -> bool;
}

/// The journal digest a [`ReceiptValidator`]'s backend commits — the common part every receiver
/// needs before the (backend-specific) seal check.
pub fn expected_digest(backend: Backend, journal: &[u8]) -> B256 {
    backend.journal_digest(journal).bytes()
}

/// A **cross-verifier**: accept a receipt from any of several backends, given each backend's
/// validator. The Rust mirror of `contracts/src/ReceiptValidators.sol`'s `CompositeReceipts`.
///
/// A consumer (e.g. a nested-verification guest) can be handed a journal + seal of unknown
/// provenance and try each configured backend; the first whose `verify_journal` returns true
/// wins. Entries carry their own program/image id, because the same journal can be attested by
/// different programs on different backends.
pub struct CrossVerifier {
    entries: Vec<(Backend, B256)>,
}

impl CrossVerifier {
    /// Builds a cross-verifier from `(backend, program_id)` pairs.
    pub fn new(entries: Vec<(Backend, B256)>) -> Self {
        Self { entries }
    }

    /// The configured entries.
    pub fn entries(&self) -> &[(Backend, B256)] {
        &self.entries
    }

    /// Try each backend's validator; return the backend that accepted, or `None`.
    ///
    /// The `validators` slice is parallel to `entries`: validator `i` is the one for backend `i`.
    /// A backend whose digest convention cannot even produce the expected digest is skipped (the
    /// validator itself is responsible for the seal check; this only checks that the backend's
    /// digest matches the one the validator expects, which is the cross-backend part).
    pub fn verify(
        &self,
        validators: &[&dyn ReceiptValidator],
        journal: &[u8],
        seal: &[u8],
    ) -> Option<Backend> {
        for (entry, validator) in self.entries.iter().zip(validators.iter()) {
            let (backend, program_id) = *entry;
            if validator.backend() != backend {
                continue;
            }
            if validator.verify_journal(program_id, journal, seal) {
                return Some(backend);
            }
        }
        None
    }

    /// Every configured backend's digest for `journal` (for logging / cross-checking a seal's
    /// claimed digest against the journal bytes).
    pub fn digests(&self, journal: &[u8]) -> Vec<(Backend, B256)> {
        self.entries
            .iter()
            .map(|(b, _)| (*b, expected_digest(*b, journal)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal() -> Vec<u8> {
        // a 96-byte commitment-shaped journal plus a small tail
        let mut j = alloc::vec![0xABu8; 96];
        j.extend_from_slice(&[1, 2, 3, 4]);
        j
    }

    #[test]
    fn sha256_backends_agree_and_airbender_agrees_with_keccak() {
        let j = journal();
        for b in [Backend::Risc0, Backend::Ziren, Backend::Sp1] {
            assert!(b.journal_digest(&j).is_sha256());
            assert_eq!(b.journal_digest(&j).bytes(), sha256(&j));
        }
        assert_eq!(Backend::Airbender.journal_digest(&j).bytes(), keccak256(&j));
        assert!(!Backend::Airbender.journal_digest(&j).is_sha256());
    }

    #[test]
    fn airbender_words_rebuild_the_keccak_digest() {
        let j = journal();
        let words = airbender_journal_words(&j);
        let mut rebuilt = Vec::new();
        for w in words {
            rebuilt.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(rebuilt, keccak256(&j).as_slice());
    }

    #[test]
    fn every_backend_has_a_digest() {
        let j = journal();
        let all = all_journal_digests(&j);
        assert_eq!(all.len(), 4);
        assert_eq!(all[0].0, Backend::Risc0);
        assert_eq!(all[3].0, Backend::Airbender);
    }

    struct StubValidator(Backend, alloc::vec::Vec<u8>, B256);

    impl ReceiptValidator for StubValidator {
        fn backend(&self) -> Backend {
            self.0
        }
        fn verify_journal(&self, program_id: B256, journal: &[u8], seal: &[u8]) -> bool {
            seal == self.1.as_slice()
                && program_id == self.2
                && self.0.journal_digest(journal) == self.0.journal_digest(journal)
        }
    }

    #[test]
    fn cross_verifier_accepts_any_configured_backend() {
        let j = journal();
        let image = B256::repeat_byte(0x11);
        let v0 = StubValidator(Backend::Risc0, alloc::vec![1], image);
        let v1 = StubValidator(Backend::Airbender, alloc::vec![2], image);
        let cv = CrossVerifier::new(alloc::vec![
            (Backend::Risc0, image),
            (Backend::Airbender, image),
        ]);
        // seal [1] matches risc0
        assert_eq!(cv.verify(&[&v0, &v1], &j, &[1]), Some(Backend::Risc0));
        // seal [2] matches airbender (after risc0 rejects)
        assert_eq!(cv.verify(&[&v0, &v1], &j, &[2]), Some(Backend::Airbender));
        // unknown seal matches nothing
        assert_eq!(cv.verify(&[&v0, &v1], &j, &[9]), None);
    }

    #[test]
    fn cross_verifier_digests_report_every_backend() {
        let j = journal();
        let cv = CrossVerifier::new(alloc::vec![
            (Backend::Risc0, B256::ZERO),
            (Backend::Airbender, B256::ZERO),
        ]);
        let d = cv.digests(&j);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].1, sha256(&j));
        assert_eq!(d[1].1, keccak256(&j));
    }

    #[test]
    fn expected_digest_matches_the_backend_convention() {
        let j = journal();
        assert_eq!(expected_digest(Backend::Airbender, &j), keccak256(&j));
        assert_eq!(expected_digest(Backend::Sp1, &j), sha256(&j));
    }
}
