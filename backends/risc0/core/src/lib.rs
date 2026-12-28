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

//! risc0 zkVM guest glue for `steel-core`.
//!
//! Provides the [`OracleTransport`] implementation backed by a risc0 `slice_io` syscall channel,
//! so [`EthOracleEnv`] can fetch chain state through the VM (no host preflight), and a small
//! helper to run the two-phase guest program.
//!
//! Pair with `steel-risc0-host` on the host side, which installs the matching `slice_io` handler
//! answering queries from an RPC provider.

use steel_core::{
    Commitment, OracleError,
    ethereum::EthChainSpec,
    oracle::{EthOracleEnv, OracleBlockId, OracleTransport},
};

/// Name of the `slice_io` syscall channel used for the state oracle.
///
/// Must equal the `declare_syscall!`-generated name (`module_path::SYS_STATE_ORACLE`) — risc0
/// registers `io_callback` handlers under the guest's declared syscall name.
pub const ORACLE_SYSCALL_NAME: &str = "steel_risc0_core::SYS_STATE_ORACLE";

risc0_zkvm_platform::declare_syscall! {
    /// Syscall name object for the state oracle channel.
    pub SYS_STATE_ORACLE
}

/// risc0 [`OracleTransport`] using the `slice_io` syscall channel.
///
/// Guest-only: requires the `zkvm` target.
///
/// Responses are chunked: a single `ecall_read` is limited to 1024 bytes (`MAX_IO_BYTES`), so
/// payloads larger than one frame are transferred over multiple roundtrips:
/// - frame 0 (this request): reply is `n_chunks: u8`.
/// - frame 1 (empty): reply is the chunk-size list (2 bytes LE per chunk).
/// - frames 2..: each reply is the next chunk's raw bytes.
#[derive(Debug, Default, Clone, Copy)]
pub struct Risc0OracleTransport;

impl OracleTransport for Risc0OracleTransport {
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, OracleError> {
        // each exchange() is one send_recv_slice pair (send request bytes, receive reply)
        let n_chunks = Self::exchange(request)?;
        if n_chunks.len() != 1 {
            return Err(OracleError::Transport("bad chunk count frame".into()));
        }
        let n = n_chunks[0] as usize;
        if n == 0 {
            return Err(OracleError::Transport("zero oracle response chunks".into()));
        }
        let sizes_raw = Self::exchange(&[])?;
        if sizes_raw.len() != n * 2 {
            return Err(OracleError::Transport("chunk size list mismatch".into()));
        }
        let sizes: Vec<usize> = sizes_raw
            .chunks(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
            .collect();
        let mut response = Vec::with_capacity(sizes.iter().sum());
        for size in sizes {
            let chunk = Self::exchange(&[])?;
            if chunk.len() != size {
                return Err(OracleError::Transport("chunk size mismatch".into()));
            }
            response.extend_from_slice(&chunk);
        }
        Ok(response)
    }
}

impl Risc0OracleTransport {
    fn exchange(request: &[u8]) -> Result<Vec<u8>, OracleError> {
        let response: &[u8] = risc0_zkvm::guest::env::send_recv_slice(SYS_STATE_ORACLE, request);
        Ok(response.to_vec())
    }
}

/// Initializes the oracle-backed environment for the given block and returns it together with
/// the chain spec for later use.
///
/// This is phase 1 of the guest program: after running the app closure against the returned
/// environment (recording), call [`EthOracleEnv::finalize`] and re-run the app against the
/// validated environment before committing the journal.
pub fn init(
    chain_spec: EthChainSpec,
    block: OracleBlockId,
) -> Result<EthOracleEnv<Risc0OracleTransport, steel_core::oracle::CborCodec>, OracleError> {
    EthOracleEnv::init(chain_spec, block, Risc0OracleTransport)
}

/// Commits the validated environment's [Commitment] to the journal in the exact ABI encoding
/// expected by the on-chain `Steel.sol` verifier.
pub fn commit_journal(commitment: &Commitment) {
    risc0_zkvm::guest::env::commit_slice(&commitment.abi_encode());
}

/// Proof-level nesting for risc0: verify an inner risc0 receipt inside the guest via
/// [`risc0_zkvm::guest::env::verify`], which registers an *assumption* (`sys_verify_integrity`).
/// The outer receipt then proves the inner claim, so a Steel commitment can be carried in from
/// another risc0 proof.
#[derive(Debug, Default, Clone, Copy)]
pub struct Risc0InnerVerifier;

impl steel_core::nested::InnerProofVerifier for Risc0InnerVerifier {
    /// The inner journal bytes; risc0 commits `sha256(journal)` and `env::verify` takes the
    /// journal itself (it computes the digest).
    type Proof = Vec<u8>;

    fn verify(
        &self,
        program_id: alloy_primitives::B256,
        journal: &Vec<u8>,
    ) -> Result<steel_core::nested::InnerProofStatement, steel_core::nested::InnerProofError> {
        let image_id = risc0_zkvm::sha::Digest::from_bytes(program_id.0);
        risc0_zkvm::guest::env::verify(image_id, journal.as_slice())
            .map_err(|_| steel_core::nested::InnerProofError::Rejected(journal.clone()))?;
        let digest = <risc0_zkvm::sha::Impl as risc0_zkvm::sha::Sha256>::hash_bytes(journal);
        let mut sb = [0u8; 32];
        sb.copy_from_slice(digest.as_bytes());
        let statement_digest = alloy_primitives::B256::from(sb);
        let commitment = Commitment::from_journal(journal)
            .map_err(steel_core::nested::InnerProofError::Journal)?;
        Ok(steel_core::nested::InnerProofStatement {
            program_id,
            statement_digest,
            commitment,
        })
    }
}
