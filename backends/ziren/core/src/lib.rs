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

//! Ziren (zkMIPS) guest glue for `steel-core`.
//!
//! Provides the [`OracleTransport`] implementation backed by a Ziren runtime *hook*: the guest
//! writes the encoded query to a dedicated file descriptor, the host's registered hook computes
//! the reply and splices it into the guest's input stream, and the guest reads it back with
//! `io::read_vec()`.
//!
//! Pair with `steel-ziren-host` on the host side, which registers the matching hook on the
//! execution context.
//!
//! Unlike risc0's `send_recv_slice` (which caps a single `ecall_read` at 1024 bytes and forces
//! chunking), Ziren hooks splice the whole reply into the input stream, so a response is a
//! single `read_vec()`.
//!
//! Ziren's guest stdlib is `std`-linked (its crates use `std::io`), so this backend enables
//! `steel-core/std` rather than `no_std`.

use steel_core::{
    Commitment, OracleError,
    ethereum::EthChainSpec,
    oracle::{EthOracleEnv, OracleBlockId, OracleTransport},
};

/// File descriptor used for the steel state-oracle hook.
///
/// Must be ≥ Ziren's `LOWEST_ALLOWED_FD` (10) and not collide with the VM's built-in fds
/// (0-8) or hooks (5-10). The host must register its hook on this exact fd.
pub const ORACLE_HOOK_FD: u32 = 100;

/// Ziren [`OracleTransport`] using the runtime hook channel on [`ORACLE_HOOK_FD`].
#[derive(Debug, Default, Clone, Copy)]
pub struct ZirenOracleTransport;

impl OracleTransport for ZirenOracleTransport {
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, OracleError> {
        // writing to the hook fd invokes the host hook; its reply is spliced into the input
        // stream, so the very next read_vec() returns it
        zkm_zkvm::io::write(ORACLE_HOOK_FD, request);
        let response: Vec<u8> = zkm_zkvm::io::read_vec();
        if response.is_empty() {
            return Err(OracleError::Transport("empty oracle hook reply".into()));
        }
        Ok(response)
    }
}

/// Initializes the oracle-backed environment for the given block.
///
/// This is phase 1 of the guest program: after running the app closure against the returned
/// environment (recording), call [`EthOracleEnv::finalize`] and re-run the app against the
/// validated environment before committing the journal.
#[cfg(feature = "codec-cbor")]
pub fn init(
    chain_spec: EthChainSpec,
    block: OracleBlockId,
) -> Result<EthOracleEnv<ZirenOracleTransport, steel_core::oracle::CborCodec>, OracleError> {
    EthOracleEnv::init(chain_spec, block, ZirenOracleTransport)
}

/// Commits the validated environment's [Commitment] to the public values in the exact ABI
/// encoding expected by the on-chain `Steel.sol` verifier.
pub fn commit_journal(commitment: &Commitment) {
    zkm_zkvm::io::commit_slice(&commitment.abi_encode());
}

/// Proof-level nesting for Ziren: verify an inner Ziren proof inside the guest via the deferred
/// proofs mechanism (`verify_zkm_proof`), which folds `(vk_hash, pv_digest)` into
/// `DEFERRED_PROOFS_DIGEST`; the recursion layer then checks each carried proof.
///
/// The Ziren program id is the 32-byte `programVKey` (`vk.bytes32()`), which is the 8 KoalaBear
/// words the syscall takes. This mirrors `eth/utils/attest/rust/attest-ziren-guest`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZirenInnerVerifier;

impl steel_core::nested::InnerProofVerifier for ZirenInnerVerifier {
    /// The inner statement digest (Ziren's public-values digest the deferred-proof syscall binds).
    type Proof = [u8; 32];

    fn verify(
        &self,
        program_id: alloy_primitives::B256,
        pv_digest: &[u8; 32],
    ) -> Result<steel_core::nested::InnerProofStatement, steel_core::nested::InnerProofError> {
        let vk_words = ziren_vk_words(&program_id.0);
        zkm_zkvm::lib::verify::verify_zkm_proof(&vk_words, pv_digest);
        Ok(steel_core::nested::InnerProofStatement {
            program_id,
            statement_digest: alloy_primitives::B256::from(*pv_digest),
            commitment: steel_core::Commitment::default(),
        })
    }
}

/// Splits a 32-byte Ziren `programVKey` into its 8 KoalaBear words (the inverse of Ziren's
/// `koalabears_to_bn254`): `value = sum_i word[i] * 2^(31*(7-i))`.
///
/// Panics if the top byte is non-zero (a valid key is a 248-bit value in a 32-byte word).
pub fn ziren_vk_words(program_id: &[u8; 32]) -> [u32; 8] {
    assert!(program_id[0] == 0, "programVKey exceeds 248 bits");
    let mut rem = [0u8; 31];
    rem.copy_from_slice(&program_id[1..]);
    let mut words = [0u32; 8];
    for slot in words.iter_mut().rev() {
        let mut acc: u64 = 0;
        for b in rem.iter_mut() {
            let cur = (acc << 8) | u64::from(*b);
            *b = (cur / (1 << 31)) as u8;
            acc = cur % (1 << 31);
        }
        *slot = acc as u32;
    }
    words
}
