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

//! SP1 guest glue for `steel-core`.
//!
//! # Why SP1 is not a syscall channel
//!
//! SP1's guest input (`sp1_zkvm::io::read` / `read_vec`) is a **pre-filled** buffer written into
//! `SP1Stdin` by the host before the program runs; there is no guest→host callback the way
//! risc0's `send_recv_slice` or Ziren's runtime hook provides. (SP1 v6.10 does expose a
//! `HookRegistry` on its executor context, but the executor in that release does not dispatch
//! custom file descriptors — only its fixed built-ins — so a hook cannot carry the steel oracle.)
//!
//! The oracle protocol therefore runs **pre-fetched**: the host runs the app once natively with
//! a recording [`OracleTransport`](steel_core::oracle::OracleTransport) (the preflight), which
//! yields the ordered list of encoded [`OracleResponse`](steel_core::oracle::OracleResponse)s;
//! those responses are pushed into `SP1Stdin` ahead of the program, and this crate's transport
//! hands them out **in order**, one per `roundtrip`.
//!
//! Soundness is unchanged: the guest *validates* every response (state trie proofs against the
//! committed block's state root, receipt proofs, ancestor header hashes) exactly as on the other
//! backends, so the transport is a fetch channel, never a trust boundary.
//!
//! The host must produce the responses in the same order the guest asks for them. That holds
//! because the recording pass the host runs is the *same* program code path (see
//! [`steel_sp1_host::preflight`]): both are deterministic given the same state.

use steel_core::{
    Commitment, OracleError,
    ethereum::EthChainSpec,
    oracle::{EthOracleEnv, OracleBlockId, OracleTransport},
};

/// The number of prefetched responses the guest reads from `SP1Stdin`.
///
/// The host writes this first, then one `write_vec` per encoded response, then the application's
/// own input (e.g. the [`CallProofRequest`](steel_callproof::CallProofRequest)). The transport
/// consumes the responses; the app then reads its own input after them.
pub fn init(
    chain_spec: EthChainSpec,
    block: OracleBlockId,
) -> Result<EthOracleEnv<Sp1PrefetchedTransport, steel_core::oracle::CborCodec>, OracleError> {
    let responses = read_prefetched();
    init_with_responses(chain_spec, block, responses)
}

/// Reads the prefetched oracle responses off the SP1 input stream: a `u32` count then that many
/// length-prefixed byte vectors (each written with `SP1Stdin::write_vec`).
pub fn read_prefetched() -> Vec<Vec<u8>> {
    let count: u32 = sp1_zkvm::io::read();
    (0..count).map(|_| sp1_zkvm::io::read_vec()).collect()
}

/// Build the oracle environment from an already-read response list.
pub fn init_with_responses(
    chain_spec: EthChainSpec,
    block: OracleBlockId,
    responses: Vec<Vec<u8>>,
) -> Result<EthOracleEnv<Sp1PrefetchedTransport, steel_core::oracle::CborCodec>, OracleError> {
    EthOracleEnv::init(chain_spec, block, Sp1PrefetchedTransport::new(responses))
}

/// An in-guest [`OracleTransport`] that hands out the host's prefetched responses in order.
///
/// Each response is exactly what the host's preflight recording produced for the query the guest
/// is about to send; the guest pops one per `roundtrip`. An under-run is a hard error (the host
/// prefetched fewer responses than the program asked for).
#[derive(Debug, Default, Clone)]
pub struct Sp1PrefetchedTransport {
    responses: Vec<Vec<u8>>,
    next: usize,
}

impl Sp1PrefetchedTransport {
    /// Build a transport over the prefetched responses.
    pub fn new(responses: Vec<Vec<u8>>) -> Self {
        Self {
            responses,
            next: 0,
        }
    }

    /// How many responses remain unused (a guest that ran out should have consumed them all).
    pub fn remaining(&self) -> usize {
        self.responses.len() - self.next
    }
}

impl OracleTransport for Sp1PrefetchedTransport {
    fn roundtrip(&mut self, _request: &[u8]) -> Result<Vec<u8>, OracleError> {
        let response = self
            .responses
            .get(self.next)
            .cloned()
            .ok_or_else(|| {
                OracleError::Transport(
                    "sp1 oracle: guest asked for more responses than the host prefetched".into(),
                )
            })?;
        self.next += 1;
        Ok(response)
    }
}

/// Commits the validated environment's [Commitment] to SP1's public values, in the exact ABI
/// encoding the on-chain `Steel.sol` verifier expects (96 bytes).
pub fn commit_journal(commitment: &Commitment) {
    sp1_zkvm::io::commit_slice(&commitment.abi_encode());
}

/// Proof-level nesting for SP1: verify an inner SP1 proof inside the guest via
/// `syscall_verify_sp1_proof`, which updates `DEFERRED_PROOFS_DIGEST` with
/// `p2_hash(prev || vk_digest || pv_digest)`; the recursion layer checks it.
#[derive(Debug, Default, Clone, Copy)]
pub struct Sp1InnerVerifier;

impl steel_core::nested::InnerProofVerifier for Sp1InnerVerifier {
    /// The inner proof's 32-byte public-values digest (SP1's `pv_digest`).
    type Proof = [u8; 32];

    fn verify(
        &self,
        program_id: alloy_primitives::B256,
        pv_digest: &[u8; 32],
    ) -> Result<steel_core::nested::InnerProofStatement, steel_core::nested::InnerProofError> {
        // sp1_zkvm takes (vk_digest: [u64; 4], pv_digest: [u64; 4]) little-endian words.
        let vk: [u64; 4] = u64_words(&program_id.0);
        let pv: [u64; 4] = u64_words(pv_digest);
        sp1_zkvm::syscalls::syscall_verify_sp1_proof(&vk, &pv);
        Ok(steel_core::nested::InnerProofStatement {
            program_id,
            statement_digest: alloy_primitives::B256::from(*pv_digest),
            commitment: steel_core::Commitment::default(),
        })
    }
}

/// The 32 bytes as 4 little-endian `u64` words (SP1's syscall argument layout).
fn u64_words(bytes: &[u8; 32]) -> [u64; 4] {
    let mut out = [0u64; 4];
    for (i, w) in out.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        *w = u64::from_le_bytes(b);
    }
    out
}
