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

//! Airbender guest glue for `steel-core`.
//!
//! Airbender talks to the host over the non-determinism CSR (`0x7c0`): a *query* is two words
//! written to it (a query ID, then one input word), and the *response* is the words the guest
//! then reads back. The pinned Airbender version formalizes this as the memory-based query
//! protocol (`riscv_transpiler::oracle`), which is what this backend uses:
//!
//! - this crate (guest) sends [`STEEL_STATE_QUERY_ID`] with the **address** of the encoded
//!   request in guest memory, then reads the framed response words back;
//! - `steel-airbender-host` implements `OracleQueryProcessor` for the same query ID: it reads
//!   the request from guest RAM (`QuerierMemory`) and appends the encoded response.
//!
//! Payload encoding is `steel-core`'s oracle codec, so the same [`OracleQuery`]s and
//! [`OracleResponse`]s cross the boundary as on the other backends.
//!
//! # Journal mapping
//!
//! Airbender's provable public output is the 8 words in registers `x10..x17` (32 bytes), while
//! the `Steel.sol` journal is `commitment.abi_encode()` (96 bytes). Airbender therefore commits
//! a **binding**: [`journal_words`] returns the 8 little-endian words of
//! `keccak256(commitment.abi_encode())`. Off-chain verification recomputes the 96-byte journal
//! from the calldata and checks this hash; [`journal_bytes`] still exposes the full ABI journal
//! for comparison against the other backends.

use steel_core::{
    Commitment, OracleError,
    ethereum::EthChainSpec,
    oracle::{EthOracleEnv, OracleBlockId, OracleTransport},
};

/// Query ID of the steel state oracle in Airbender's memory-based query protocol.
///
/// Query IDs are allocated per program; the host registers its processor under exactly this ID.
pub const STEEL_STATE_QUERY_ID: u32 = 0x5354_4545; // "STEE"

/// Airbender [`OracleTransport`] over the non-determinism CSR query protocol.
///
/// One roundtrip is: write the query ID, write the request's guest address, then read the
/// response's word count and payload words. The request is passed **by address** so a large
/// proof payload stays in guest RAM and the host reads it through `QuerierMemory` while the
/// guest waits — nothing is shifted word by word through registers.
#[derive(Debug, Default, Clone, Copy)]
pub struct AirbenderOracleTransport;

impl OracleTransport for AirbenderOracleTransport {
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, OracleError> {
        let mut request_words = frame_words(request);
        // query ID, then the guest address of the input (the host reads it during the query)
        airbender_rt::sys::write_word(STEEL_STATE_QUERY_ID);
        airbender_rt::sys::write_word(request_words.as_mut_ptr().expose_provenance() as u32);
        // the response is a byte length word followed by its padded payload words
        let len = airbender_rt::sys::read_word() as usize;
        let n_words = len.div_ceil(4);
        let mut response = Vec::with_capacity(n_words + 1);
        response.push(len as u32);
        for _ in 0..n_words {
            response.push(airbender_rt::sys::read_word());
        }
        // keep the request alive until after the host has read it
        core::hint::black_box(&mut request_words);
        Ok(deframe_words(&response))
    }
}

/// Encodes `bytes` as a length word plus padded little-endian `u32` words.
fn frame_words(bytes: &[u8]) -> Vec<u32> {
    let mut words = Vec::with_capacity(1 + bytes.len().div_ceil(4));
    words.push(bytes.len() as u32);
    for chunk in bytes.chunks(4) {
        let mut padded = [0u8; 4];
        padded[..chunk.len()].copy_from_slice(chunk);
        words.push(u32::from_le_bytes(padded));
    }
    words
}

/// Decodes words produced by [`frame_words`].
fn deframe_words(words: &[u32]) -> Vec<u8> {
    let Some((len, payload)) = words.split_first() else {
        return Vec::new();
    };
    let len = *len as usize;
    let mut bytes = Vec::with_capacity(len);
    for word in payload {
        for byte in word.to_le_bytes() {
            if bytes.len() == len {
                return bytes;
            }
            bytes.push(byte);
        }
    }
    bytes
}

/// Initializes the oracle-backed environment for the given block.
///
/// This is phase 1 of the guest program: after running the app closure against the returned
/// environment (recording), call [`EthOracleEnv::finalize`] and re-run the app against the
/// validated environment before committing the journal.
#[cfg(feature = "codec-postcard")]
pub fn init(
    chain_spec: EthChainSpec,
    block: OracleBlockId,
) -> Result<EthOracleEnv<AirbenderOracleTransport, steel_core::oracle::PostcardCodec>, OracleError>
{
    EthOracleEnv::init(chain_spec, block, AirbenderOracleTransport)
}

/// The Airbender public output: the 8 words of `keccak256(commitment.abi_encode())`.
///
/// Words are little-endian; concatenating them yields the 32-byte digest.
#[cfg(feature = "codec-postcard")]
pub fn journal_words(commitment: &Commitment) -> [u32; 8] {
    let digest = alloy_primitives::keccak256(commitment.abi_encode());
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

/// The full 96-byte `Steel.sol` ABI journal (for cross-backend comparison).
#[cfg(feature = "codec-postcard")]
pub fn journal_bytes(commitment: &Commitment) -> Vec<u8> {
    commitment.abi_encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        for bytes in [&b""[..], b"a", b"abcd", b"abcde", &[7u8; 300][..]] {
            let words = frame_words(bytes);
            assert_eq!(deframe_words(&words), bytes);
        }
    }

    #[test]
    fn journal_words_are_the_keccak_of_the_abi_journal() {
        let commitment = Commitment::default();
        let digest = alloy_primitives::keccak256(commitment.abi_encode());
        let words = journal_words(&commitment);
        let mut rebuilt = Vec::new();
        for word in words {
            rebuilt.extend_from_slice(&word.to_le_bytes());
        }
        assert_eq!(rebuilt, digest.as_slice());
    }
}
